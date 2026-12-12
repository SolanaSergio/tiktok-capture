#!/usr/bin/env python3
# capture_run.py — spawn TikTok on the redroid device, attach Frida,
# collect JSONL capture to capture.jsonl. Headless-friendly.
# usage: capture_run.py [seconds]
import frida, json, sys, time

PKG = 'com.ss.android.ugc.tiktok.pro'
OUT = 'capture.jsonl'
DURATION = int(sys.argv[1]) if len(sys.argv) > 1 else 480

def main():
    dev = frida.get_usb_device(timeout=60)
    try:
        dev.kill(PKG)
    except Exception:
        pass
    pid = dev.spawn([PKG])
    sess = dev.attach(pid)
    src = open('capture_signs.js').read()
    script = sess.create_script(src)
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
    dev.resume(pid)
    print(f'[+] capturing for {DURATION}s — app signs requests on its own', flush=True)
    t0 = time.time()
    while time.time() - t0 < DURATION:
        time.sleep(1)
    f.close()
    try:
        sess.detach(); dev.kill(pid)
    except Exception:
        pass
    print('[+] done ->', OUT, flush=True)

if __name__ == '__main__':
    main()
