#!/usr/bin/env python3
# capture_run.py — launch TikTok inside the redroid container (via docker exec,
# no adb), wait for the process, attach Frida over the mapped 27042 port,
# collect JSONL.
# usage: capture_run.py [seconds]
import frida, json, sys, time, subprocess

PKG = 'com.ss.android.ugc.tiktok.pro'
OUT = 'capture.jsonl'
DURATION = int(sys.argv[1]) if len(sys.argv) > 1 else 480
CONTAINER = 'redroid'

def dc(cmd, tries=3, cap=60):
    """docker exec into the container; returns stdout ('' on failure)."""
    args = ['docker', 'exec', '-e', 'PATH=/system/bin:/system/xbin',
            CONTAINER, 'sh', '-c', cmd]
    for _ in range(tries):
        try:
            return subprocess.run(args, capture_output=True, text=True,
                                  timeout=cap).stdout.strip()
        except subprocess.TimeoutExpired:
            time.sleep(3)
    return ''

def wait_pid(pkg, timeout=420):
    t0 = time.time()
    while time.time() - t0 < timeout:
        out = dc(f'pidof {pkg}')
        if out.isdigit():
            return int(out)
        # exact-name match only — child procs like <pkg>:web share the prefix
        out = dc(f'ps -A -o PID,NAME 2>/dev/null || ps -A')
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[-1] == pkg and parts[0].isdigit():
                return int(parts[0])
        time.sleep(4)
    return None

def resolve_launcher(pkg):
    out = dc(f'cmd package resolve-activity --brief -a android.intent.action.MAIN '
             f'-c android.intent.category.LAUNCHER {pkg}')
    lines = [l.strip() for l in out.splitlines() if '/' in l]
    return lines[-1] if lines else None

def main():
    dc(f'am force-stop {PKG}')
    comp = resolve_launcher(PKG)
    print(f'[+] launcher component: {comp}', flush=True)
    if comp:
        dc(f'am start -n {comp}')
    else:
        dc(f'monkey -p {PKG} -c android.intent.category.LAUNCHER 1')
    print('[+] app launched, waiting for process...', flush=True)
    pid = wait_pid(PKG)
    if not pid:
        print('[!] app never showed a process — logcat tail:', flush=True)
        print(dc('logcat -d -t 400 | tail -80', cap=90), flush=True)
        sys.exit(1)
    mgr = frida.get_device_manager()
    devs = []
    for port in ('127.0.0.1:27042', '127.0.0.1:27043'):  # x86 then x86_64 server
        try:
            devs.append(mgr.add_remote_device(port))
        except Exception as e:
            print(f'   remote device {port} unavailable: {e}', flush=True)

    # injection into the 32-bit translated process is racy — give ART a
    # long settle window, then one clean attach; relaunch on restart
    sess = None
    for attempt in range(6):
        print('[+] waiting for app to settle...', flush=True)
        time.sleep(35)
        pid = wait_pid(PKG, timeout=15)
        if not pid:
            print('   app gone — relaunching', flush=True)
            if comp:
                dc(f'am start -n {comp}')
            continue
        print(f'[+] pid {pid} — attach attempt {attempt}', flush=True)
        for dev in devs:
            try:
                sess = dev.attach(pid)
                break
            except Exception as e:
                print(f'   {type(e).__name__}: {str(e)[:80]}', flush=True)
        if sess:
            break
        # attach crashed the process — relaunch fresh for next attempt
        dc(f'am force-stop {PKG}'); time.sleep(2)
        if comp:
            dc(f'am start -n {comp}')
        else:
            dc(f'monkey -p {PKG} -c android.intent.category.LAUNCHER 1')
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

    def on_msg(m, d):
        if m['type'] == 'send':
            line = json.dumps(m['payload'])
            print(line[:300], flush=True)
            f.write(line + '\n')
        elif m['type'] == 'error':
            print('SCRIPT ERROR:', m.get('description'), file=sys.stderr, flush=True)
            f.write(json.dumps({'ev': 'error', 'desc': m.get('description')}) + '\n')

    script.on('message', on_msg)
    script.load()
    print(f'[+] capturing for {DURATION}s', flush=True)
    t0 = time.time()
    while time.time() - t0 < DURATION:
        time.sleep(1)
    # on-demand oracle probes — controlled matrix:
    #  A1/A2 same input 3s apart -> isolates time-dependent bytes
    #  B1 different query        -> isolates URL contribution
    #  C1 different endpoint     -> path contribution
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
    for tag, u, h in probes:
        try:
            res = script.exports.sign(u, h)
            line = json.dumps({'ev': 'oracle', 'tag': tag, 'url': u, 'res': res})
            print(line[:2000], flush=True)
            f.write(line + '\n')
        except Exception as e:
            print(f'[!] oracle {tag} failed:', e, flush=True)
        time.sleep(3)
    f.close()
    print('[+] done ->', OUT, flush=True)

if __name__ == '__main__':
    main()
