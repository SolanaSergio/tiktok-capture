#!/usr/bin/env python3
# capture_run.py — launch TikTok via adb (cold start under ARM translation
# is slow), wait for the process, attach Frida, collect JSONL.
# usage: capture_run.py [seconds]
import frida, json, sys, time, subprocess

PKG = 'com.ss.android.ugc.tiktok.pro'
OUT = 'capture.jsonl'
DURATION = int(sys.argv[1]) if len(sys.argv) > 1 else 480
ADB = ['adb', '-s', '127.0.0.1:5555', 'shell']

def adb(cmd):
    return subprocess.run(ADB + [cmd], capture_output=True, text=True, timeout=30).stdout.strip()

def wait_pid(pkg, timeout=300):
    t0 = time.time()
    while time.time() - t0 < timeout:
        for probe in (f'pidof {pkg}',):
            out = adb(probe)
            if out.isdigit():
                return int(out)
        out = adb(f'ps -A | grep {pkg} | head -5')
        if out.strip():
            m = out.split()
            for tok in m:
                if tok.isdigit() and int(tok) > 100:
                    return int(tok)
        time.sleep(3)
    return None

def resolve_launcher(pkg):
    out = adb(f'cmd package resolve-activity --brief -a android.intent.action.MAIN '
              f'-c android.intent.category.LAUNCHER {pkg}')
    lines = [l.strip() for l in out.splitlines() if '/' in l]
    return lines[-1] if lines else None

def main():
    subprocess.run(ADB + [f'am force-stop {PKG}'], capture_output=True)
    comp = resolve_launcher(PKG)
    print(f'[+] launcher component: {comp}', flush=True)
    if comp:
        subprocess.run(ADB + [f'am start -n {comp}'], capture_output=True)
    else:
        subprocess.run(ADB + [f'monkey -p {PKG} -c android.intent.category.LAUNCHER 1'],
                       capture_output=True)
    print('[+] app launched, waiting for process...', flush=True)
    pid = wait_pid(PKG)
    if not pid:
        print('[!] app never showed a process — check logcat', flush=True)
        subprocess.run(ADB + ['logcat -d -t 600 | tail -120'],
                       capture_output=False)
        sys.exit(1)
    print(f'[+] pid {pid} — attaching frida', flush=True)

    dev = frida.get_usb_device(timeout=60)
    # give ART time to come up inside the process
    time.sleep(10)
    sess = dev.attach(pid)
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
    f.close()
    print('[+] done ->', OUT, flush=True)

if __name__ == '__main__':
    main()
