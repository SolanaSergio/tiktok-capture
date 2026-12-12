#!/usr/bin/env python3
# analyze_capture.py — correlate captured sign calls against the
# pure-Python xg12 model to pin scalar semantics + wire encoding.
# Runs anywhere python3 is available (copy capture.jsonl back).
import json, sys, itertools, hashlib
sys.path.insert(0, '../')
sys.path.insert(0, '.')
try:
    from metasec_sign import xg12
except ImportError:
    sys.path.insert(0, 'tools')
    from metasec_sign import xg12

HDRS = ('X-Gorgon', 'x-gorgon', 'X-Khronos', 'x-khronos',
        'X-Ladon', 'x-ladon', 'X-Argus', 'x-argus',
        'X-Ss-Req-Ticket', 'x-ss-req-ticket', 'x-ss-stub', 'X-SS-STUB')

def pairs(ret):
    """Return dict from captured flat [k,v,...] list."""
    if not isinstance(ret, dict) or 'arr' not in ret:
        return {}
    a = ret['arr']
    return {a[i].lower(): a[i+1] for i in range(0, len(a)-1, 2)}

def stub_md5(arg4):
    """Dig x-ss-stub (= body md5 hex) out of the 5th arg."""
    if not isinstance(arg4, dict):
        return None
    for c in (arg4.get('map') or {}, *(arg4.get('arr') or [])):
        pass
    if arg4.get('map'):
        for k, v in arg4['map'].items():
            if 'stub' in k.lower():
                return v
    if arg4.get('arr'):
        for i, k in enumerate(arg4['arr']):
            if 'stub' in str(k).lower() and i+1 < len(arg4['arr']):
                return arg4['arr'][i+1]
    return None

def scalar_candidates(ts_ms, handle=None, khronos=None, rticket=None):
    ts = ts_ms // 1000
    c = {
        'ts_s': ts, 'ts_ms': ts_ms, 'ts_ms_hi': ts_ms >> 32,
        'ts_ms_lo': ts_ms & 0xffffffff, '0': 0,
        'ts_s-1': ts-1, 'ts_s+1': ts+1,
    }
    if handle is not None:
        c['handle_s'] = handle
        c['handle_u'] = handle & 0xffffffff
    if khronos is not None:
        c['khronos'] = khronos
    if rticket is not None:
        c['rticket'] = rticket
        c['rticket_s'] = rticket // 1000
        c['rticket_lo'] = rticket & 0xffffffff
        c['rticket_hi'] = rticket >> 32
    return c

def gorgon_windows(ghex):
    """Yield (label, bytes) candidate cipher windows of the 26B wire
    format 0404|chk2|0000|16B cipher|4B tail plus whole-blob fallbacks."""
    try:
        b = bytes.fromhex(ghex)
    except ValueError:
        return []
    out = [('whole', b)]
    if len(b) == 26:
        out.append(('cipher16', b[7:23]))
        for off in range(5):
            out.append((f'w{off}', b[7+off:7+off+12]))
    elif len(b) >= 12:
        for off in range(len(b) - 11):
            out.append((f'w{off}', b[off:off+12]))
    return out

def arg_int(a):
    if isinstance(a, (int, float)):
        return int(a)
    try:
        return int(a)
    except (TypeError, ValueError):
        return None

def rticket_of(url):
    import re
    m = re.search(r'_rticket=(\d+)', str(url))
    return int(m.group(1)) if m else None

def main(path='capture.jsonl'):
    rows = [json.loads(l) for l in open(path)]
    signs = [r for r in rows if r.get('ev') == 'ka'
             and r.get('args') and str(r['args'][0]).endswith('3000001')]
    print(f'{len(signs)} sign calls captured')
    for i, s in enumerate(signs):
        url = s['args'][3] if len(s['args']) > 3 else ''
        query = url.split('?', 1)[1] if '?' in str(url) else str(url)
        handle = arg_int(s['args'][2]) if len(s['args']) > 2 else None
        hdrs = pairs(s.get('ret'))
        stub = stub_md5(s['args'][4] if len(s['args']) > 4 else None)
        body = bytes.fromhex(stub) if stub and all(
            c in '0123456789abcdefABCDEF' for c in stub) else (stub or '').encode()
        gorg = hdrs.get('x-gorgon', '')
        khr = arg_int(hdrs.get('x-khronos'))
        print(f'\n--- call {i} ts={s["ts"]} handle={handle} url={str(url)[:80]}')
        print('    hdrs:', {k: v[:60] for k, v in hdrs.items()})
        print('    stub:', stub)
        if not gorg:
            continue
        hits = []
        cand = scalar_candidates(int(s['ts']), handle, khr, rticket_of(url))
        windows = gorgon_windows(gorg)
        for (na, sa), (nb, sb), ver, (wl, wb) in itertools.product(
                cand.items(), cand.items(), [1, 2, 3, 4, 5, 7, 8], windows):
            out = xg12(query.encode(), body or b'', sa, sb, version=ver)
            if out == wb:
                hits.append((na, nb, ver, wl))
        print('    MATCHES:', hits if hits else 'none')
        # controlled diff vs other calls: which wire bytes move?
        print('    wire:', gorg)

if __name__ == '__main__':
    main(*sys.argv[1:])
