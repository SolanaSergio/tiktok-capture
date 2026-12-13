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
CONTAINER = 'redroid'
DC_MODE = os.environ.get('DC', 'docker')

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

    # headless boot already ran the app without UI — just attach.
    # otherwise prefer spawn() so the agent is in before app code runs.
    sess = None
    spawned_dev = None
    if not headless:
        dc(f'am force-stop {PKG}')
        for dev in devs:
            try:
                pid = dev.spawn([PKG])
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
                print(f'[+] spawned pid {pid} via {dev} — agent in before launch',
                      flush=True)
                break
            except Exception as e:
                print(f'   spawn failed: {type(e).__name__}: {str(e)[:80]}',
                      flush=True)
    if sess is None:
        # debugger-gate the launch: -w suspends the app in attach_vm until a
        # debugger arrives, giving an unlimited attach window (userdebug builds
        # allow this for any package); clear-debug-app resumes it afterwards.
        # The suspended proc's cmdline isn't the pkg name yet — find it as the
        # NEW pid after am start.
        dc(f'am force-stop {PKG}')
        dc(f'am set-debug-app -w {PKG}')
        before = proc_pids()
        if comp:
            dc(f'am start -n {comp}')
        sess = None
        for attempt in range(40):
            pid = new_app_pid(before)
            if pid is None:
                if attempt and attempt % 10 == 0 and comp:
                    dc(f'am start -n {comp}')
                time.sleep(2)
                continue
            print(f'[+] pid {pid} (new proc) — attach attempt {attempt}', flush=True)
            for dev in devs:
                ok, r = run_with_timeout(lambda: dev.attach(pid), 25)
                if ok:
                    sess = r
                    break
                print(f'   attach: {str(r)[:80]}', flush=True)
            if sess:
                break
            before.add(pid)  # dead already — exclude and keep looking
            time.sleep(1)
    if sess is None:
        print('[!] attach failed — what frida sees:', flush=True)
        try:
            for p in dev.enumerate_processes():
                print(f'   proc {p.pid} {p.name}', flush=True)
        except Exception as e:
            print('   enumerate failed:', e, flush=True)
        print('[!] logcat:', flush=True)
        print(dc('logcat -d -t 500 | grep -iE "tiktok|aweme|metasec|libc|SIG|abort|crash|DEBUG" | tail -60',
                 cap=90), flush=True)
        sys.exit(1)
    script = sess.create_script(open('capture_signs.js').read())
    f = open(OUT, 'a', buffering=1)

    oracle_ready = [False]
    ka_seen = [0]
    def on_msg(m, d):
        if m['type'] == 'send':
            p = m['payload']
            if isinstance(p, dict) and p.get('msg') == 'oracle ready':
                oracle_ready[0] = True
            if isinstance(p, dict) and p.get('ev') == 'ka':
                ka_seen[0] += 1
            line = json.dumps(p)
            print(line[:300], flush=True)
            f.write(line + '\n')
        elif m['type'] == 'error':
            print('SCRIPT ERROR:', m.get('description'), file=sys.stderr, flush=True)
            f.write(json.dumps({'ev': 'error', 'desc': m.get('description')}) + '\n')

    script.on('message', on_msg)
    ok, r = run_with_timeout(script.load, 40)
    if not ok:
        print(f'[!] script.load blocked/failed: {r} — giving up', flush=True)
        sys.exit(1)
    if spawned_dev is not None:
        spawned_dev.resume(pid)
        print('[+] resumed spawned app', flush=True)
        # spawn lands as a "pre-top-activity" proc — nudge AMS to actually bind
        # it, else main() parks forever in futex_do_wait
        if comp:
            dc(f'am start -n {comp}')
    else:
        # release the debugger-gated app — hooks are already live
        dc('am clear-debug-app')
        print('[+] released debug-gated app', flush=True)
    # liveness: if no k.a traffic within 90s the process is stalled/wrong —
    # dump its state + Java stacks (kill -3 -> logcat), then relaunch+attach
    t_l = time.time()
    dumped = False
    while ka_seen[0] == 0 and time.time() - t_l < 90:
        if getattr(sess, 'is_detached', False):
            break
        if not dumped and time.time() - t_l > 25:
            dumped = True
            dc(f'kill -3 {pid}')  # dumps Java thread stacks to logcat
            print('[!] no k.a after 25s — proc state:', flush=True)
            print(dc(f'cat /proc/{pid}/status | head -8'), flush=True)
            print(dc(f'cat /proc/{pid}/wchan'), flush=True)
        time.sleep(0.5)
    if dumped:
        print('--- kill -3 java stacks ---', flush=True)
        print(dc('logcat -d | grep -E "tid=1 |held mutexes|waiting to lock|utex-|Futex|at (java|com|dalvik)|Bad monitor|blocked on" | head -60', cap=90), flush=True)
    if ka_seen[0] == 0 and sess is not None:
        print('[!] no k.a traffic after 90s — relaunching', flush=True)
        run_with_timeout(sess.detach, 10)
        dc(f'am force-stop {PKG}')
        if comp:
            dc(f'am start -n {comp}')
        sess = None
        for attempt in range(30):
            pid = wait_pid(PKG, timeout=25)
            if not pid:
                if comp:
                    dc(f'am start -n {comp}')
                continue
            print(f'[+] pid {pid} — re-attach attempt {attempt}', flush=True)
            for dev in devs:
                ok, r = run_with_timeout(lambda: dev.attach(pid), 25)
                if ok:
                    sess = r
                    break
                print(f'   re-attach: {str(r)[:60]}', flush=True)
            if sess:
                print(f'[+] re-attached to live pid {pid}', flush=True)
                script = sess.create_script(
                    open('capture_signs.js').read())
                script.on('message', on_msg)
                ok, r = run_with_timeout(script.load, 40)
                if not ok:
                    print(f'[!] re-attach script.load: {r}', flush=True)
                    sess = None
                    continue
                break
            time.sleep(1)
        if sess is None:
            print('[!] re-attach failed', flush=True)
    print(f'[+] capturing for {DURATION}s', flush=True)

    # on-demand oracle probes — controlled matrix:
    #  A1/A2 same input ~0.5s apart -> isolates time-dependent bytes
    #  B1 different query           -> isolates URL contribution
    #  C1 different endpoint        -> path contribution
    # the app dies ~1-2s after resume (lyncard SEGV) — fire the instant the
    # rpc export registers, tight 300ms retries
    ua = ('["user-agent","com.ss.android.ugc.tiktok.pro/480104 (Linux; U; '
          'Android 11; en; redroid11_x86_64; Build/RD2A.211001.002)"]')
    base = ('https://api16-normal-c-useast2a.tiktokv.com/aweme/v1/user/'
            '?device_platform=android&aid=473824')
    probes = [
        ('A1', base + '&_rticket=1797099999000', ua),
        ('A2', base + '&_rticket=1797099999000', ua),
        ('B1', base + '&_rticket=1797099999000&probe_extra=1', ua),
        ('C1', 'https://api16-normal-c-useast2a.tiktokv.com/aweme/v2/feed/'
               '?aid=473824&_rticket=1797099999000', ua),
    ]
    t0 = time.time()
    w0 = time.time()
    while not oracle_ready[0] and time.time() - w0 < 10:
        if getattr(sess, 'is_detached', False):
            break
        time.sleep(0.05)
    pending = list(probes)
    while pending and time.time() - t0 < 120:
        if getattr(sess, 'is_detached', False):
            print('[!] detached during probes', flush=True)
            break
        tag, u, h = pending[0]
        # the RPC is synchronous with no timeout — a blocking invoke inside the
        # app would hang forever, so run it in a thread and give up after 15s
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
            print(f'[!] oracle {tag} rpc timeout (invoke blocked)', flush=True)
            pending.pop(0)  # don't retry a call that deadlocks the target
            continue
        if 'exc' in box:
            print(f'[!] oracle {tag} rpc err: {str(box["exc"])[:80]}', flush=True)
            time.sleep(0.3)
            continue
        res = box['res']
        line = json.dumps({'ev': 'oracle', 'tag': tag, 'url': u, 'res': res})
        print(line[:2000], flush=True)
        f.write(line + '\n')
        if isinstance(res, dict) and res.get('error'):
            time.sleep(0.35)  # natives not registered yet — retry same probe
            continue
        pending.pop(0)
        time.sleep(0.5)
    # keep collecting natural sign calls for whatever life is left
    detached_at = None
    while time.time() - t0 < DURATION:
        time.sleep(1)
        if detached_at is None and getattr(sess, 'is_detached', False):
            detached_at = int(time.time() - t0)
            print(f'[!] session detached at t={detached_at}s', flush=True)
            break
    f.close()

    # post-mortem: why did the script die (if it did)?
    alive = dc('ls /proc/%d/cmdline 2>/dev/null' % pid)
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

if __name__ == '__main__':
    main()
