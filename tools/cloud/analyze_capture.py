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

def scalar_candidates(ts_ms):
    ts = ts_ms // 1000
    return {
        'ts_s': ts, 'ts_ms': ts_ms, 'ts_ms_hi': ts_ms >> 32,
        'ts_ms_lo': ts_ms & 0xffffffff, '0': 0,
        'ts_s-1': ts-1, 'ts_s+1': ts+1,
    }

def main(path='capture.jsonl'):
    rows = [json.loads(l) for l in open(path)]
    signs = [r for r in rows if r.get('ev') == 'ka'
             and r.get('args') and str(r['args'][0]).endswith('3000001')]
    print(f'{len(signs)} sign calls captured')
    for i, s in enumerate(signs):
        url = s['args'][3] if len(s['args']) > 3 else ''
        # query component: everything after '?'
        query = url.split('?', 1)[1] if '?' in str(url) else str(url)
        hdrs = pairs(s.get('ret'))
        stub = stub_md5(s['args'][4] if len(s['args']) > 4 else None)
        body = bytes.fromhex(stub) if stub and all(
            c in '0123456789abcdefABCDEF' for c in stub) else (stub or '').encode()
        gorg = hdrs.get('x-gorgon', '')
        print(f'\n--- call {i} ts={s["ts"]} url={str(url)[:80]}')
        print('    hdrs:', {k: v[:60] for k, v in hdrs.items()})
        print('    stub:', stub)
        if not gorg:
            continue
        # hypothesis search
        hits = []
        cand = scalar_candidates(int(s['ts']))
        for (na, sa), (nb, sb), ver in itertools.product(
                cand.items(), cand.items(), [1, 2, 3, 4, 5, 7, 8]):
            out = xg12(query.encode(), body or b'', sa, sb, version=ver)
            if out.hex() in gorg.lower():
                hits.append((na, nb, ver))
        print('    MATCHES:', hits if hits else 'none')
        # also dump raw candidates for eyeballing
        if not hits:
            for ver in (5, 8):
                for na, sa in list(cand.items())[:3]:
                    o = xg12(query.encode(), body or b'',
                             sa, cand['ts_s'], version=ver)
                    print(f'    try v{ver} a={na} b=ts_s -> {o.hex()}')

if __name__ == '__main__':
    main(*sys.argv[1:])
