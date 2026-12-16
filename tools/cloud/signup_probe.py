#!/usr/bin/env python3
# signup_probe.py — drive the app's own LX/1EGs send_code/check_code/rvl
# via Frida inside a live spawn. Self-contained: spawn, attach, load
# signup_probe.js, fire probes, log all events to OUT.
#
# usage: signup_probe.py [email] [types_csv]
import frida, sys, json, time, threading, subprocess, secrets, urllib.request

PKG = 'com.ss.android.ugc.tiktok.pro'
OUT = 'signup_probe.jsonl'

if len(sys.argv) > 1 and '@' in sys.argv[1]:
    email = sys.argv[1]
else:
    # create a disposable mail.tm inbox for the probe
    dom = json.loads(urllib.request.urlopen('https://api.mail.tm/domains', timeout=20).read())['hydra:member'][0]['domain']
    email = 'ttpro' + secrets.token_hex(4) + '@' + dom
    pw = secrets.token_urlsafe(12)
    try:
        urllib.request.urlopen(urllib.request.Request('https://api.mail.tm/accounts', data=json.dumps({'address': email, 'password': pw}).encode(), headers={'Content-Type': 'application/json'}), timeout=20)
        tok = json.loads(urllib.request.urlopen(urllib.request.Request('https://api.mail.tm/token', data=json.dumps({'address': email, 'password': pw}).encode(), headers={'Content-Type': 'application/json'}), timeout=20).read())['token']
        json.dump({'addr': email, 'pw': pw, 'token': tok}, open('/tmp/mt_probe.json', 'w'))
        print('[+] mail.tm inbox:', email, flush=True)
    except Exception as e:
        print(f'[!] mail.tm failed ({e}) — inbox unread but send still fires', flush=True)
    sys.argv = [sys.argv[0], email] + sys.argv[1:]
types = [int(x) for x in (sys.argv[2].split(',') if len(sys.argv) > 2 else ['4', '1', '6', '30'])]

f = open(OUT, 'a', buffering=1)

def dc(cmd, cap=30):
    try:
        return subprocess.run(['adb', 'shell', cmd], capture_output=True,
                              text=True, timeout=cap).stdout.strip()
    except Exception:
        return ''

mgr = frida.get_device_manager()
devs = []
for port in ('127.0.0.1:27042', '127.0.0.1:27043'):
    try:
        devs.append(mgr.add_remote_device(port))
    except Exception as e:
        print(f'[!] remote {port}: {e}', flush=True)
print(f'[+] frida devices: {devs}', flush=True)

pending = list(types)

def attempt(type_):
    for dev in devs:
        try:
            dc(f'am force-stop {PKG}')
            pid = dev.spawn([PKG])
            sess = dev.attach(pid)
            sc = sess.create_script(open('signup_probe.js').read())
            ready = [False]
            def on_msg(m, d):
                if m['type'] == 'send':
                    p = m['payload']
                    f.write(json.dumps(p) + '\n')
                    print(json.dumps(p)[:400], flush=True)
                    if isinstance(p, dict) and p.get('ev') == 'probe-ready':
                        ready[0] = True
                elif m['type'] == 'error':
                    print('SCRIPT ERROR:', m.get('description'), flush=True)
            sc.on('message', on_msg)
            sc.load()
            dev.resume(pid)
            t0 = time.time()
            while not ready[0] and time.time() - t0 < 15:
                time.sleep(0.2)
            if not ready[0]:
                print('[!] probe-ready never came', flush=True)
                try: sess.detach()
                except Exception: pass
                return 'notready'
            box = {}
            def _call():
                try:
                    box['r'] = sc.exports_sync.sendcode(email, '', type_, None)
                except Exception as e:
                    box['e'] = e
            t = threading.Thread(target=_call, daemon=True)
            t.start(); t.join(15)
            r = box.get('r', {'exc': str(box.get('e'))})
            print(f'[+] sendcode t{type_} -> {r}', flush=True)
            f.write(json.dumps({'ev': 'probe-call', 't': type_, 'r': r}) + '\n')
            # give the async request+parse time to land in hooks
            time.sleep(9)
            try: sess.detach()
            except Exception: pass
            return 'done'
        except Exception as e:
            print(f'[!] spawn/attach fail {dev}: {str(e)[:120]}', flush=True)
            dc(f'am force-stop {PKG}')
            continue
    return 'nodev'

for t in pending:
    res = attempt(t)
    print(f'== t{t}: {res}', flush=True)
f.close()
