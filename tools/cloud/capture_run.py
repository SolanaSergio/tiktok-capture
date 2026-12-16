#!/usr/bin/env python3
# capture_run.py — launch TikTok on the device, wait for the process, attach
# Frida over the forwarded 27042 port, collect JSONL.
# Device commands: `docker exec` into the redroid container by default, or
# `adb shell` when DC=adb (Android-emulator backend).
# usage: DC=adb|docker capture_run.py [seconds]
import frida, json, sys, time, subprocess, os, threading

PKG = 'com.ss.android.ugc.tiktok.pro'
OUT = 'capture.jsonl'
DURATION = int(sys.argv[1]) if len(sys.argv) > 1 else 480
NATURAL_ONLY = os.environ.get('NATURAL_ONLY') == '1'
NATURAL_WAIT = float(os.environ.get('NATURAL_WAIT', '60'))
ORACLE_DELAY = float(os.environ.get('ORACLE_DELAY', '0'))
SPAWN_ONLY = os.environ.get('SPAWN_ONLY') == '1'
NO_NATIVE = os.environ.get('NO_NATIVE') == '1'
CONTAINER = 'redroid'
DC_MODE = os.environ.get('DC', 'docker')

# (handle-id, b64 cipher) sealed-string pairs harvested from live captures —
# fed back through callk(0x1000001) to verify decoder determinism.
DEC_SWEEP = [
    ('d0088c', 'Oz9QSAZgZg=='),          # .msdata
    ('1a00dc', 'KHdXVA=='),              # http
    ('5ac03f', 'LHcEVA=='),              # http (2nd handle)
    ('5d470a', 'amtU'),                  # .ms
    ('81521c', 'KjxLCAxtLxVgYycwQwg='),  # TTNetInit
    ('bdd986', 'e2kEWTggaEE='),          # host_aid
    ('39511f', 'MT9Neg94NA=='),          # sdk_aid
    ('e9106d', 'Zj5SSxtnUypMcw=='),      # reportURLs
    ('f70f65', 'VDpNBgwscVtVL2cw'),      # Content-Type
    ('4d2783', 'PStVV0ooOEJqYw=='),      # x-tt-logid
    ('48e6f9', 'PXcCVhQ8MgghYzYuW1Y='),  # x-tt-request-tag
    ('dc7d7a', 'YzERXlglKRIyeXRtVBg='),  # v05.03.04-alpha.2
]

def dc(cmd, tries=3, cap=60):
    """run cmd on-device; returns stdout ('' on failure)."""
    if DC_MODE == 'adb':
        args = ['adb', 'shell', cmd]
    else:
        args = ['docker', 'exec', '-e', 'PATH=/system/bin:/system/xbin',
                CONTAINER, 'sh', '-c', cmd]
    for _ in range(tries):
        try:
            return subprocess.run(args, capture_output=True, text=True,
                                  timeout=cap).stdout.strip()
        except subprocess.TimeoutExpired:
            time.sleep(3)
    return ''

def run_with_timeout(fn, secs):
    """run fn() in a daemon thread; returns (ok, result-or-exception)."""
    box = {}
    def _w():
        try:
            box['r'] = fn()
        except Exception as e:
            box['e'] = e
    t = threading.Thread(target=_w, daemon=True)
    t.start()
    t.join(secs)
    if t.is_alive():
        return False, 'timeout'
    return ('e' not in box), box.get('r', box.get('e'))

def wait_pid(pkg, timeout=420):
    # pidof matches 15-char-truncated comm -> also hits <pkg>:web children;
    # match the full cmdline instead
    t0 = time.time()
    while time.time() - t0 < timeout:
        out = dc(f'for p in /proc/[0-9]*/cmdline; do '
                 f'c=$(tr -d "\\0 " < "$p" 2>/dev/null); '
                 f'[ "$c" = "{pkg}" ] && echo "${{p%%/cmdline*}}"; done')
        for line in out.splitlines():
            d = ''.join(ch for ch in line if ch.isdigit())
            if d:
                return int(d)
        out = dc(f'ps -A -o PID,NAME 2>/dev/null || ps -A')
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[-1] == pkg and parts[0].isdigit():
                cl = dc(f'tr "\\0" " " < /proc/{parts[0]}/cmdline').strip()
                if cl == pkg:
                    return int(parts[0])
        time.sleep(4)
    return None

def proc_pids():
    out = dc('ls /proc | grep -E "^[0-9]+$"')
    return set(int(x) for x in out.split() if x.isdigit())

def new_app_pid(before):
    """a debug-suspended app's cmdline isn't the pkg name yet — spot it as a
    NEW pid whose cmdline isn't empty."""
    out = dc('for p in /proc/[0-9]*/cmdline; do c=$(tr "\\0" " " < "$p" '
             '2>/dev/null); [ -n "$c" ] && echo "${p%%/cmdline*} $c"; done')
    for line in out.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2:
            d = ''.join(ch for ch in parts[0] if ch.isdigit())
            if d and int(d) not in before:
                return int(d)
    return None

def new_zygote_children(before):
    """Freshly-forked app procs (exe=app_process*, cmdline not yet pkg-named).
    Returns [(pid, exe)]. Catches the proc at fork time — long before
    handleBindApplication — so a SIGSTOP freezes it pre-init."""
    out = dc('for p in /proc/[0-9]*/exe; do e=$(readlink "$p" 2>/dev/null); '
             'case "$e" in *app_process*) echo "${p%%/exe} $e";; esac; done')
    cands = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2:
            d = ''.join(ch for ch in parts[0] if ch.isdigit())
            if d and int(d) not in before:
                cands.append((int(d), parts[1]))
    return cands

def resolve_launcher(pkg):
    out = dc(f'cmd package resolve-activity --brief -a android.intent.action.MAIN '
             f'-c android.intent.category.LAUNCHER {pkg}')
    lines = [l.strip() for l in out.splitlines() if '/' in l]
    return lines[-1] if lines else None

def launch_headless():
    """Boot the app WITHOUT a UI — broadcast a self-delivered intent so
    Application.onCreate (metasec init) runs but no Activity/Lynx renders."""
    for intent in (
        f'-f 0x20 -a android.intent.action.MY_PACKAGE_REPLACED -p {PKG} -d package:{PKG}',
        f'-f 0x20 -a android.intent.action.BOOT_COMPLETED -p {PKG}',
    ):
        dc(f'am broadcast {intent}')
        time.sleep(3)
        if wait_pid(PKG, timeout=8):
            return True
    return False

def main():
    dc(f'am force-stop {PKG}')
    # network stays ON — every app .so except libmetasec_ov.so is delivered
    # by zoin post-install; killing it guarantees the lynx null-deref crash
    comp = resolve_launcher(PKG)
    print(f'[+] launcher component: {comp}', flush=True)
    headless = False
    pid = None
    if not SPAWN_ONLY:
        headless = launch_headless()
        if headless:
            print('[+] headless boot succeeded (no UI)', flush=True)
        else:
            if comp:
                dc(f'am start -n {comp}')
            else:
                dc(f'monkey -p {PKG} -c android.intent.category.LAUNCHER 1')
        print('[+] app launched, waiting for process...', flush=True)
        pid = wait_pid(PKG)
        if not pid:
            print('[!] app never showed a process — diagnostics:', flush=True)
            print(dc('am start -n ' + (comp or PKG) + ' 2>&1 | head -10'), flush=True)
            print(dc('logcat -d -b crash -t 200 | tail -60', cap=90), flush=True)
            print(dc('logcat -d -t 1200 | grep -iE "ActivityManager|Start proc|zygote|houdini|native.bridge|tiktok|aweme|linker|dlopen|SIG|Fatal" | tail -80',
                     cap=90), flush=True)
            sys.exit(1)
    mgr = frida.get_device_manager()
    devs = []
    for port in ('127.0.0.1:27042', '127.0.0.1:27043'):  # x86 then x86_64 server
        try:
            devs.append(mgr.add_remote_device(port))
        except Exception as e:
            print(f'   remote device {port} unavailable: {e}', flush=True)

    # Respawn cycle loop: the proc survives only ~10-12s before a
    # zoin-missing-lib null-call kills it (DefaultDispatch/lynx workers we
    # can't suppress). Each cycle respawns -> attaches -> signs a fresh
    # probe batch, turning one short window into many per run.
    f = open(OUT, 'a', buffering=1)
    t_all = time.time()
    live_scripts = []  # keep Script refs — GC'ing one unloads it mid-cycle

    spawn_dead = [False]  # frida-arm spawn dies vs 64-bit zygote — retry is waste

    def run_cycle(cycle):
        sess = None
        spawned_dev = None
        if not spawn_dead[0]:
            dc(f'am force-stop {PKG}')
            for dev in devs:
                try:
                    ok, r = run_with_timeout(lambda: dev.spawn([PKG]), 25)
                    if not ok:
                        raise RuntimeError('spawn timeout/fail: %s' % r)
                    pid = r
                    exe = dc(f'readlink /proc/{pid}/exe')
                    print(f'   spawned pid {pid} exe={exe}', flush=True)
                    if 'app_process64' in exe:
                        print('   wrong ABI (64-bit) — killing', flush=True)
                        dc(f'am force-stop {PKG}')
                        continue
                    ok, r = run_with_timeout(lambda: dev.attach(pid), 25)
                    if not ok:
                        raise RuntimeError('attach timeout/fail: %s' % r)
                    sess = r
                    spawned_dev = dev
                    print(f'[+] spawned pid {pid} via {dev} — agent in '
                          'before launch', flush=True)
                    break
                except Exception as e:
                    print(f'   spawn failed: {type(e).__name__}: '
                          f'{str(e)[:80]}', flush=True)
                    spawn_dead[0] = True
        if sess is None:
            # catch-on-fork: launch normally, attach the instant the fresh
            # zygote child appears (app_process32 = our app; the old -w
            # debug gate parked the proc in Debug.waitForDebugger which
            # clear-debug-app can't undo, and SIGSTOP blocks frida's
            # injector — attach needs the proc running).
            dc(f'am force-stop {PKG}')
            dc(f'am clear-debug-app')
            before = proc_pids()
            if comp:
                dc(f'am start -n {comp}')
            pid = None
            for attempt in range(240):
                cands = new_zygote_children(before)
                if not cands:
                    if attempt and attempt % 60 == 0 and comp:
                        dc(f'am start -n {comp}')
                    time.sleep(0.5)
                    continue
                # 32-bit children only (app primaryCpuAbi=armeabi-v7a);
                # arm server (27042) first for 32-bit procs
                cands.sort(key=lambda c: 'app_process32' not in c[1])
                pid, exe = cands[0]
                if 'app_process64' in exe:
                    before.add(pid)  # foreign 64-bit proc — not our app
                    continue
                order = sorted(devs,
                               key=lambda d: '27042' not in str(d))
                print(f'[+] pid {pid} new app proc exe={exe} — attaching',
                      flush=True)
                for dev in order:
                    ok, r = run_with_timeout(lambda: dev.attach(pid), 25)
                    if ok:
                        sess = r
                        print(f'   attached pid {pid} via {dev}', flush=True)
                        break
                    print(f'   attach: {str(r)[:80]}', flush=True)
                if sess:
                    break
                before.add(pid)  # dead already — exclude and keep looking
                time.sleep(1)
        if sess is None:
            print('[!] attach failed — what frida sees:', flush=True)
            try:
                for p in devs[0].enumerate_processes():
                    print(f'   proc {p.pid} {p.name}', flush=True)
            except Exception as e:
                print('   enumerate failed:', e, flush=True)
            print('[!] logcat:', flush=True)
            print(dc('logcat -d -t 500 | grep -iE "tiktok|aweme|metasec|libc|SIG|abort|crash|DEBUG" | tail -60',
                     cap=90), flush=True)
            if cycle == 1:
                sys.exit(1)
            return
        js = open('capture_signs.js').read()
        sdi = os.environ.get('SDI_INJECT')
        if sdi:
            # first occurrence only — the second is the guard literal and
            # replacing it makes the guard self-trigger (SDI_INJECT -> null)
            js = js.replace('__SDI_INJECT__', sdi, 1)
        script = sess.create_script(js)
        live_scripts.append(script)
        nat = None
        if not NO_NATIVE:
            try:
                nat = sess.create_script(open('capture_native.js').read())
                live_scripts.append(nat)
            except Exception as e:
                print(f'   native script create failed: {e}', flush=True)

        oracle_ready = [False]
        ka_seen = [0]
        memdump_done = [False]
        nat_sign = [None]  # first natural 0x3000001 call: (url, hdr_list, ret)
        dec_handles = set()  # live 0x1000001 handles seen this cycle
        def on_msg(m, d):
            if m['type'] == 'send':
                p = m['payload']
                if isinstance(p, dict) and p.get('msg') == 'oracle ready':
                    oracle_ready[0] = True
                if (isinstance(p, dict) and p.get('ev') == 'memdump'
                        and (p.get('msg') == 'done'
                             or str(p.get('msg', '')).startswith('failed'))):
                    memdump_done[0] = True
                if isinstance(p, dict) and p.get('ev') in (
                        'ka', 'msb', 'fio', 'xgtap', 'svctap',
                        'cryptap', 'plttap', 'plttap-agg', 'oracle', 'oracle-xcp'):
                    ka_seen[0] += 1
                    a0 = p.get('args') or []
                    if a0[:1] == [16777217] and len(a0) > 3 \
                            and isinstance(a0[3], str):
                        dec_handles.add(a0[3])
                    # stash a natural sign call for oracle replay
                    a = p.get('args') or []
                    if (nat_sign[0] is None and a[:1] == [50331649]
                            and isinstance(a[3], str)
                            and isinstance(p.get('ret'), dict)
                            and isinstance(p['ret'].get('arr'), list)
                            and isinstance(a[4], dict)
                            and isinstance(a[4].get('arr'), list)
                            and len(a[4]['arr']) > 0):
                        nat_sign[0] = (a[3], a[4]['arr'], p['ret']['arr'])
                line = json.dumps(p)
                # stdout carries every event — plttap/plttap-agg flood
                # would bloat GHA logs and slow the runner; disk keeps all.
                if not (isinstance(p, dict)
                        and p.get('ev') in ('plttap', 'plttap-agg')):
                    print(line[:300], flush=True)
                f.write(line + '\n')
            elif m['type'] == 'error':
                print('SCRIPT ERROR:', m.get('description'),
                      file=sys.stderr, flush=True)
                f.write(json.dumps({'ev': 'error',
                                    'desc': m.get('description')}) + '\n')

        script.on('message', on_msg)
        if nat is not None:
            nat.on('message', on_msg)
            okn, rn = run_with_timeout(nat.load, 20)
            if not okn:
                print(f'[!] native script.load failed: {rn}', flush=True)
                nat = None
        ok, r = run_with_timeout(script.load, 40)
        if not ok:
            print(f'[!] script.load blocked/failed: {r} — next cycle',
                  flush=True)
            run_with_timeout(sess.detach, 10)
            dc(f'am force-stop {PKG}')
            return
        if spawned_dev is not None:
            spawned_dev.resume(pid)
            print('[+] resumed spawned app', flush=True)
            # spawn lands as a "pre-top-activity" proc — nudge AMS to
            # actually bind it, else main() parks forever in futex_do_wait
            if comp:
                dc(f'am start -n {comp}')
        else:
            dc(f'am clear-debug-app')  # belt&braces — no-op without -w gate
            print('[+] proc already running — hooks live', flush=True)
        # liveness: k.a flows ~1s in when healthy; give 45s for cold
        # translation, debuggerd at 25s for diagnosis, then next cycle
        t_l = time.time()
        dumped = False
        while ka_seen[0] == 0 and time.time() - t_l < 45:
            if getattr(sess, 'is_detached', False):
                break
            if not dumped and time.time() - t_l > 25:
                dumped = True
                print('[!] no k.a after 25s — proc state:', flush=True)
                print(dc(f'cat /proc/{pid}/status | head -8'), flush=True)
                print(dc(f'cat /proc/{pid}/wchan'), flush=True)
                print('--- debuggerd backtrace ---', flush=True)
                print(dc(f'debuggerd -b {pid} 2>/dev/null | head -120',
                         cap=140), flush=True)
            time.sleep(0.5)
        if ka_seen[0] == 0:
            print('[!] no k.a traffic — next cycle', flush=True)
            run_with_timeout(sess.detach, 10)
            dc(f'am force-stop {PKG}')
            return
        print(f'[+] capturing (cycle {cycle})', flush=True)

        if NATURAL_ONLY:
            t_n = time.time()
            while (time.time() - t_n < NATURAL_WAIT
                   and not getattr(sess, 'is_detached', False)):
                time.sleep(1)
        elif ORACLE_DELAY:
            t_d = time.time()
            while (time.time() - t_d < ORACLE_DELAY
                   and not getattr(sess, 'is_detached', False)):
                time.sleep(1)

        # on-demand oracle probes — controlled matrix with fresh _rticket:
        #  A1/A2 same input ~0.5s apart -> isolates time-dependent bytes
        #  B1 different query           -> isolates URL contribution
        #  C1 different endpoint        -> path contribution
        #  D1/D2 second pass            -> handle-reuse stability
        ua = ('["user-agent","com.ss.android.ugc.tiktok.pro/480104 (Linux; U; '
              'Android 11; en; redroid11_x86_64; Build/RD2A.211001.002)"]')
        # fixed _rticket inside a cycle so same-url probes share time input
        fx = '&_rticket=%d' % int(time.time() * 1000)
        def rt():
            return '&_rticket=%d' % int(time.time() * 1000)
        base = ('https://api16-normal-c-useast2a.tiktokv.com/aweme/v1/user/'
                '?device_platform=android&aid=473824')
        probes = [
            # S1/S2: BYTE-IDENTICAL inputs — determinism check (nonce?)
            (f'c{cycle}S1', base + fx, ua),
            (f'c{cycle}S2', base + fx, ua),
            # V1: single-char mutation — avalanche sanity
            (f'c{cycle}V1', base + fx + '&z=0', ua),
            # R1: exact replay of a natural sign call (added post-hoc below)
            (f'c{cycle}D1', base + rt(), ua),
            (f'c{cycle}D2', base + rt(), ua),
        ]
        if NATURAL_ONLY:
            probes = []
        t0 = time.time()
        w0 = time.time()
        while not oracle_ready[0] and time.time() - w0 < 10:
            if getattr(sess, 'is_detached', False):
                break
            time.sleep(0.05)
        if not oracle_ready[0]:
            # Java bridge dead (redroid-arm): the native inline oracle in
            # capture_native.js self-drives the sign matrix — running the
            # java-side probes here just burns 15s-per-call timeouts.
            print('[i] java oracle not ready — skipping java-side probes '
                  '(native oracle self-drives)', flush=True)
            probes = []
        pending = list(probes)
        while pending and time.time() - t0 < 30:
            if getattr(sess, 'is_detached', False):
                print('[!] detached during probes', flush=True)
                break
            tag, u, h = pending[0]
            # the RPC is synchronous with no timeout — a blocking invoke
            # inside the app would hang forever, so run it in a thread and
            # give up after 15s
            box = {}
            def _call():
                try:
                    box['res'] = script.exports.sign(u, h)
                except Exception as e:
                    box['exc'] = e
            t = threading.Thread(target=_call, daemon=True)
            t.start()
            t.join(15)
            if t.is_alive():
                print(f'[!] oracle {tag} rpc timeout (invoke blocked)',
                      flush=True)
                pending.pop(0)  # don't retry a call that deadlocks the target
                continue
            if 'exc' in box:
                print(f'[!] oracle {tag} rpc err: {str(box["exc"])[:80]}',
                      flush=True)
                time.sleep(0.3)
                continue
            res = box['res']
            line = json.dumps({'ev': 'oracle', 'tag': tag, 'url': u,
                               'res': res})
            print(line[:2000], flush=True)
            f.write(line + '\n')
            if isinstance(res, dict) and res.get('error'):
                time.sleep(0.35)  # natives not registered yet — retry
                continue
            pending.pop(0)
            time.sleep(0.4)
        # natural-sign replay: re-sign the first captured natural call's
        # exact (url, arg5) — byte-equality vs the app's own ret proves
        # determinism + that the handle isn't in the cipher path
        if nat_sign[0] is not None and not getattr(sess, 'is_detached', False):
            nurl, nhdr, nret = nat_sign[0]
            box = {}
            def _replay():
                try:
                    box['res'] = script.exports.sign(nurl, json.dumps(nhdr))
                except Exception as e:
                    box['exc'] = e
            t = threading.Thread(target=_replay, daemon=True)
            t.start()
            t.join(15)
            res = box.get('res', {'error': str(box.get('exc'))})
            match = (isinstance(res, dict)
                     and res.get('headers') == nret)
            line = json.dumps({'ev': 'oracle', 'tag': f'c{cycle}R1',
                               'url': nurl, 'res': res,
                               'natural_ret': nret, 'match': match})
            print(line[:2000], flush=True)
            f.write(line + '\n')
        # SDI probes: fire opcode 0x5000001 (sec-device-id report builder —
        # stack-trace attestation) + neighbors directly through the oracle.
        # Java-bridge-only (script.exports.callk) — skipped when the bridge
        # is dead (redroid-arm).
        if oracle_ready[0] and not NATURAL_ONLY:
            # TicketGuard probe FIRST — the spawned app lives only ~10-12s
            # and each timed-out probe burns that window.
            box = {}
            def _tgcall():
                try:
                    box['res'] = script.exports.tgprobe()
                except Exception as e:
                    box['exc'] = e
            t = threading.Thread(target=_tgcall, daemon=True)
            t.start()
            t.join(20)
            res = box.get('res', {'error': 'timeout' if t.is_alive()
                                  else str(box.get('exc'))[:120]})
            line = json.dumps({'ev': 'tgprobe', 'res': res})
            print(line[:2000], flush=True)
            f.write(line + '\n')
            # stage-2: content builders (may block) — only if stage-1 worked
            if isinstance(res, dict) and res.get('svc') == 'ok':
                box = {}
                def _tg2():
                    try:
                        box['res'] = script.exports.tgcontent()
                    except Exception as e:
                        box['exc'] = e
                t = threading.Thread(target=_tg2, daemon=True)
                t.start()
                t.join(25)
                res2 = box.get('res', {'error': 'timeout' if t.is_alive()
                                       else str(box.get('exc'))[:120]})
                line = json.dumps({'ev': 'tgcontent', 'res': res2})
                print(line[:2000], flush=True)
                f.write(line + '\n')
            for op, sarg in ((0x5000001, 'sdi_v2'), (0x5000001, 'probe'),
                             (0x5000002, 'sdi_v2'), (0x5000003, 'sdi_v2')):
                if getattr(sess, 'is_detached', False):
                    break
                box = {}
                def _scall():
                    try:
                        box['res'] = script.exports.callk(op, sarg)
                    except Exception as e:
                        box['exc'] = e
                t = threading.Thread(target=_scall, daemon=True)
                t.start()
                t.join(15)
                res = box.get('res', {'error': 'timeout' if t.is_alive()
                                      else str(box.get('exc'))[:120]})
                line = json.dumps({'ev': 'sdi_probe', 'op': hex(op),
                                   'sarg': sarg, 'res': res})
                print(line[:2000], flush=True)
                f.write(line + '\n')
                time.sleep(0.3)
        else:
            print('[i] skipping sdi/msp/get/dec probes (java bridge dead)',
                  flush=True)

        _tostreak = [0]
        def _wedged(res):
            if isinstance(res, dict) and res.get('error') == 'timeout':
                _tostreak[0] += 1
            else:
                _tostreak[0] = 0
            return _tostreak[0] >= 2

        # msp_probe: feed the captured .msdata ciphertexts through EVERY
        # live 0x1000001 decode handle — if the .msp files ride the same
        # cipher path, the right handle yields the SDI plaintext directly.
        # .msp_sdi_v2 (41B) + .msp_589c (218B) + .msf3 token (8B), run15.
        MSP_BLOBS = [
            ('sdi_v2', 'T7J6ZCJgW8oPbOgiFfTSpEL55dmNvumQZNNdIm54p4LOjbKP'
                       'T9OBvos='),
            ('msp589c', 'PWLYL4Wf8ElPraVpt+v/YHEgHquXbK9i/HFvNhlQPzBxOSl'
                        'hgm44Phj454X8cpzPfeqpYNYouTOiUjw1RDdlx9ThQaOS7LSi'
                        'lfGVwi4hMK5cCpsI8KHhR2iygx0Fi/gGdTsISHEeMbawBLfM2'
                        'd0K9GREy8dFNrbPs/hIEwQCh7wTdMVCOGkh5PAKQJDt/dUr'
                        'n+IFYjVnfiyZeWO1TRZ/L3GGODOlm+ScuBAlYaK50j/it'
                        '3V++sKOheVqAbLLLz8fiAHrlacRTpT8Gt8o02YhMTH6GV'
                        'c5BTxYp8A='),
            ('msf3', 'lXEkr3+ZuDs='),
        ]
        handles = sorted(dec_handles)[:24]
        if handles and not NATURAL_ONLY:
            for tag, b64c in MSP_BLOBS:
                for h in handles:
                    if getattr(sess, 'is_detached', False):
                        break
                    box = {}
                    def _mcall(hh=h, bb=b64c):
                        try:
                            box['res'] = script.exports.callk(0x1000001, hh, bb)
                        except Exception as e:
                            box['exc'] = e
                    t = threading.Thread(target=_mcall, daemon=True)
                    t.start()
                    t.join(10)
                    res = box.get('res', {'error': 'timeout' if t.is_alive()
                                          else str(box.get('exc'))[:120]})
                    line = json.dumps({'ev': 'msp_probe', 'blob': tag,
                                       'h': h, 'res': res})
                    print(line[:600], flush=True)
                    f.write(line + '\n')
                    time.sleep(0.1)
                    # a crashy handle kills the script — stop feeding blobs
                    if isinstance(res, dict) and ('destroyed' in str(
                            res.get('error', '')) or _wedged(res)):
                        break

        # getter-sweep AFTER msp_probe: dec_probe's callk(0x1000001, bad-handle)
        # crashes the app — anything after a destroyed script is lost.
        # opcodes that may return the sdi/token material — feed each with
        # sdi_key strings, log whatever comes back
        for op, sarg in (((0x10003, 'sdi_v2'), (0x10007, 'sdi_v2'),
                         (0x1000010, 'sdi'), (0x1000011, 'sdi'),
                         (0x1000022, 'sdi_v2'), (0x1000023, 'sdi_v2'),
                         (0x1000023, 'secdeviceid'),
                         (0x20001, 'sdi_v2'), (0x20002, 'sdi_v2'),
                         (0x20002, 'secdeviceid'), (0x30001, 'sdi_v2'),
                         (0x4000003, 'sdi_v2'), (0x4000004, 'sdi_v2'),
                         # 0x2000005/6/a BLOCK natively (thread ops) — a
                         # wedged callk hangs every later export call
                         ) if oracle_ready[0] and not NATURAL_ONLY else ()):
            if getattr(sess, 'is_detached', False):
                break
            box = {}
            def _gcall(o=op, s=sarg):
                try:
                    box['res'] = script.exports.callk(o, s)
                except Exception as e:
                    box['exc'] = e
            t = threading.Thread(target=_gcall, daemon=True)
            t.start()
            t.join(10)
            res = box.get('res', {'error': 'timeout' if t.is_alive()
                                  else str(box.get('exc'))[:120]})
            line = json.dumps({'ev': 'get_probe', 'op': hex(op),
                               'sarg': sarg, 'res': res})
            print(line[:1000], flush=True)
            f.write(line + '\n')
            time.sleep(0.15)
            if _wedged(res):
                print('[!] agent wedged — skipping remaining probes',
                      flush=True)
                break

        # re-run family hooks — facade classes load lazily; by probe time
        # more are loaded than at attach. THREADED: a synchronous RPC into
        # a wedged app hangs run_cycle forever (run14 lost get_probe to it).
        if (not getattr(sess, 'is_detached', False) and oracle_ready[0]
                and not NATURAL_ONLY):
            box = {}
            def _hcall():
                try:
                    box['res'] = script.exports.hookfamily()
                except Exception as e:
                    box['exc'] = e
            t = threading.Thread(target=_hcall, daemon=True)
            t.start()
            t.join(12)
            print('[+] hookfamily ' +
                  ('done' if not t.is_alive() else 'timed out'), flush=True)
            time.sleep(0.4)

        # decode-sweep: re-query sealed strings seen this run through the
        # oracle — confirms 0x1000001 is a pure (handle,cipher)->str decoder
        # and grows the dictionary for handles not yet naturally invoked.
        # LAST: bogus handles crash the guest process.
        import base64 as _b64
        for hstr, b64c in (DEC_SWEEP[:12]
                           if oracle_ready[0] and not NATURAL_ONLY else []):
            if getattr(sess, 'is_detached', False):
                break
            box = {}
            def _dcall(h=hstr, b=b64c):
                try:
                    box['res'] = script.exports.callk(0x1000001, h, b)
                except Exception as e:
                    box['exc'] = e
            t = threading.Thread(target=_dcall, daemon=True)
            t.start()
            t.join(15)
            res = box.get('res', {'error': 'timeout' if t.is_alive()
                                  else str(box.get('exc'))[:120]})
            line = json.dumps({'ev': 'dec_probe', 'h': hstr, 'b64': b64c,
                               'res': res})
            print(line[:2000], flush=True)
            f.write(line + '\n')
            time.sleep(0.2)

        # hold teardown until the guest-memory dump lands (ctx bucket is
        # sent first; only the early cycles need the full dump)
        if (cycle <= 2 and not NATURAL_ONLY
                and not getattr(sess, 'is_detached', False)):
            w = time.time()
            while not memdump_done[0] and time.time() - w < 25:
                if getattr(sess, 'is_detached', False):
                    break
                time.sleep(0.3)
            print('[+] memdump ' +
                  ('done' if memdump_done[0] else 'timed out'), flush=True)
        # teardown — the next iteration force-stops and re-spawns anyway
        run_with_timeout(sess.detach, 10)
        dc(f'am force-stop {PKG}')

    for cycle in range(1, 11):
        if time.time() - t_all >= DURATION:
            break
        print(f'[+] === spawn cycle {cycle} ===', flush=True)
        run_cycle(cycle)
    f.close()

    # filesystem pull — metasec's KV traffic bypasses libc (translated
    # syscalls) so we just cat the store post-capture. base64 each file
    # into the jsonl so it lands in the artifact.
    msd = f'/data/user/0/{PKG}/files/.msdata'
    print('[+] msdata pull:', flush=True)
    listing = dc(f'find {msd} -type f 2>/dev/null', cap=20)
    fl = open(OUT, 'a')
    for path in listing.splitlines():
        path = path.strip()
        if not path:
            continue
        b64 = dc(f'base64 -w0 {path} 2>/dev/null', cap=30)
        sz = dc(f'stat -c %s {path} 2>/dev/null', cap=10)
        line = json.dumps({'ev': 'msfile', 'path': path,
                           'size': sz, 'b64': b64})
        print(line[:200] + ('...' if len(line) > 200 else ''), flush=True)
        fl.write(line + '\n')
    fl.close()

    # shared_prefs pull — sec_device_id / install ids often live here
    # as plaintext alongside the .msp mirrors
    spd = f'/data/user/0/{PKG}/shared_prefs'
    print('[+] shared_prefs pull:', flush=True)
    listing = dc(f'find {spd} -type f -name "*.xml" 2>/dev/null', cap=20)
    fl = open(OUT, 'a')
    for path in listing.splitlines():
        path = path.strip()
        if not path:
            continue
        b64 = dc(f'base64 -w0 {path} 2>/dev/null', cap=30)
        line = json.dumps({'ev': 'pref', 'path': path, 'b64': b64})
        fl.write(line + '\n')
    fl.close()

    # post-mortem: why did the script die (if it did)?
    alive = wait_pid(PKG, timeout=5)
    print(f'[+] post: app alive={bool(alive)}', flush=True)
    if not alive:
        print(dc('logcat -d -t 600 | grep -iE "DEBUG|signal|abort|crash|tombstone|Bad .|tiktok" | tail -60',
                 cap=90), flush=True)
        print('--- tombstones ---', flush=True)
        print(dc('ls -t /data/tombstones/ 2>/dev/null | head -3'), flush=True)
        newest = dc('ls -t /data/tombstones/ 2>/dev/null | head -1').split()
        if newest:
            print(dc(f'cat /data/tombstones/{newest[0]} | head -80', cap=90),
                  flush=True)
    print('[+] done ->', OUT, flush=True)
    push_caps(OUT)


def push_caps(path):
    # when running inside the keep-alive loop, push a gzipped copy of the
    # capture to the `caps` branch ourselves — the loop's own pushcap is
    # baked per-dispatch, but tools/cloud refreshes every cycle.
    rid = os.environ.get('GITHUB_RUN_ID')
    tok = os.environ.get('GH_TOKEN') or os.environ.get('GITHUB_TOKEN')
    repo = os.environ.get('GITHUB_REPOSITORY')
    if not (rid and tok and repo):
        return
    try:
        import gzip, base64, urllib.request
        data = gzip.compress(open(path, 'rb').read())
        name = f'caps/{rid}/py-{int(time.time())}.jsonl.gz'
        body = json.dumps({'message': f'cap py {name}',
                           'content': base64.b64encode(data).decode(),
                           'branch': 'caps'}).encode()
        req = urllib.request.Request(
            f'https://api.github.com/repos/{repo}/contents/{name}',
            data=body, method='PUT',
            headers={'Authorization': f'Bearer {tok}',
                     'Accept': 'application/vnd.github+json',
                     'Content-Type': 'application/json'})
        urllib.request.urlopen(req, timeout=60).read()
        print('[+] pushed', name, flush=True)
    except Exception as e:
        print('[+] push_caps failed:', e, flush=True)


if __name__ == '__main__':
    main()
