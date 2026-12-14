#!/usr/bin/env python3
# analyze_capture.py v2 — universal capture analyzer.
# Handles BOTH capture formats:
#   x86 Java-bridge events: ka {args:[op,...], ret:{arr}}, msb, fio, ...
#   ARM native events:      ka {op,i1,handle,str,jobj,at} + ka-ret {ret,arr},
#                            xgtap (xg12-entry / ctx-scalars / ticket-*),
#                            fio, svctap, cryptap, plttap, regmap, seg2, cfg
# Usage: analyze_capture.py <capture.jsonl> [--json <out>] [--xg12]
# Writes <capture>.summary.json next to the input (or --json path) and
# prints a human summary. --xg12 enables the legacy brute-force matcher
# (x86 captures with captured X-Gorgon headers only; needs metasec_sign).
import json, sys, os, collections

SIGN_OP = 50331649          # 0x3000001 (integer, never a string suffix)
HDRS = ('x-gorgon', 'x-khronos', 'x-ladon', 'x-argus', 'x-ss-req-ticket',
        'x-ss-stub', 'x-argus')

def pairs_from_ret(ret):
    if not isinstance(ret, dict) or 'arr' not in ret:
        return {}
    a = ret['arr']
    return {str(a[i]).lower(): a[i + 1] for i in range(0, len(a) - 1, 2)}

def pair_native_kas(rows):
    """ARM native format: ka (onEnter) and ka-ret (onLeave) interleave
    sequentially per thread; pair them positionally. Re-entrancy across
    threads can mis-pair — flagged in the summary."""
    out = []
    pend = None
    for r in rows:
        if r.get('ev') == 'ka' and 'op' in r:
            if pend is not None:
                pend['ret'] = None  # unmatched (nested call?)
                out.append(pend)
            pend = dict(r)
        elif r.get('ev') == 'ka-ret' and pend is not None:
            pend['ret'] = r.get('ret')
            pend['ret_arr'] = r.get('arr')
            out.append(pend)
            pend = None
    if pend is not None:
        out.append(pend)
    return out

def summarize(path, want_xg12=False):
    rows = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except ValueError:
                pass
    hist = collections.Counter(r.get('ev', '?') for r in rows)
    S = {'file': os.path.abspath(path), 'events': len(rows),
         'histogram': dict(hist.most_common())}

    # ---- ka calls (both formats normalized to one table) ----
    native_kas = pair_native_kas(rows)
    java_kas = [r for r in rows if r.get('ev') == 'ka' and 'args' in r]
    ka_table = []
    for r in java_kas:
        a = r.get('args') or []
        op = a[0] if a else None
        ka_table.append({'op': op, 'handle': a[2] if len(a) > 2 else None,
                         'str': a[3] if len(a) > 3 else None,
                         'ret': r.get('ret'), 'fmt': 'java'})
    for r in native_kas:
        ka_table.append({'op': r.get('op'), 'handle': r.get('handle'),
                         'str': r.get('str'), 'jobj': r.get('jobj'),
                         'ret': r.get('ret'), 'ret_arr': r.get('ret_arr'),
                         'at': r.get('at'), 'fmt': 'native'})
    ops = collections.Counter()
    for k in ka_table:
        try:
            ops[int(k['op'])] += 1
        except (TypeError, ValueError):
            ops[str(k['op'])] += 1
    S['ka_total'] = len(ka_table)
    S['ka_ops'] = {('0x%x' % k if isinstance(k, int) else str(k)): v
                   for k, v in ops.most_common()}
    S['ka_unpaired_native'] = sum(1 for k in ka_table
                                  if k['fmt'] == 'native' and k['ret'] is None)

    # ---- sign calls (op 0x3000001) with header output ----
    signs = []
    for k in ka_table:
        try:
            is_sign = int(k['op']) == SIGN_OP
        except (TypeError, ValueError):
            continue
        if not is_sign:
            continue
        hdrs = {}
        if isinstance(k.get('ret_arr'), list):        # native
            hdrs = {str(k['ret_arr'][i]).lower(): k['ret_arr'][i + 1]
                    for i in range(0, len(k['ret_arr']) - 1, 2)}
        elif isinstance(k.get('ret'), dict):          # java
            hdrs = pairs_from_ret(k['ret'])
        signs.append({'str': str(k.get('str'))[:120],
                     'handle': k.get('handle'), 'hdrs': hdrs})
    S['sign_calls'] = len(signs)

    # ---- oracle (inline native sign matrix on redroid-arm) ----
    orc = [r for r in rows if r.get('ev') == 'oracle']
    if orc:
        steps = collections.Counter(r.get('step') for r in orc)
        S['oracle_steps'] = dict(steps)
        S['_oracle'] = orc[:40]

    # ---- xgtap: the Phase-1 pins ----
    xg = [r for r in rows if r.get('ev') == 'xgtap']
    xg_sites = collections.Counter(r.get('site') or ('msg:' + str(r.get('msg')))
                                   for r in xg)
    S['xgtap_sites'] = dict(xg_sites)
    S['xgtap_fired'] = sum(v for k, v in xg_sites.items() if not k.startswith('msg:'))
    xg_fired = [r for r in xg if r.get('site')]

    # ---- fio / msfile / svctap / cryptap ----
    fio_paths = collections.Counter()
    for r in rows:
        if r.get('ev') == 'fio' and r.get('path'):
            fio_paths[r['path'].replace(
                '/data/user/0/com.ss.android.ugc.tiktok.pro/files/', '')] += 1
    S['fio_paths'] = dict(fio_paths.most_common(20))
    svc = collections.Counter()
    for r in rows:
        if r.get('ev') == 'svctap' and 'nr' in r:
            svc[r['nr']] += 1
    S['svc_nrs'] = dict(svc.most_common(15))
    crypt_sites = collections.Counter()
    for r in rows:
        if r.get('ev') == 'cryptap' and 'va' in r:
            crypt_sites['0x%x' % r['va']] += 1
    S['cryptap_hits'] = dict(crypt_sites.most_common())

    # ---- plttap stats (post-aggregation: fn counters only) ----
    plttap_fn = collections.Counter()
    plttap_paths = collections.Counter()
    for r in rows:
        if r.get('ev') == 'plttap':
            if 'fn' in r:
                plttap_fn[r['fn']] += 1
            if r.get('path'):
                plttap_paths[r['path'].replace(
                    '/data/user/0/com.ss.android.ugc.tiktok.pro/files/', '')] += 1
    if plttap_fn:
        S['plttap_fn'] = dict(plttap_fn.most_common())
    if plttap_paths:
        S['plttap_ms_paths'] = dict(plttap_paths.most_common(20))

    # ---- legacy xg12 matcher (opt-in, x86 captures with headers) ----
    if want_xg12 and signs:
        S['xg12_matches'] = xg12_matcher(rows, signs)

    # ---- attach detail blobs for the report ----
    S['_signs'] = signs[:40]
    S['_xgtap_fired'] = xg_fired[:60]

    out = path + '.summary.json'
    slim = {k: v for k, v in S.items() if not k.startswith('_')}
    with open(out, 'w') as f:
        json.dump(slim, f, indent=1)
    report(path, S, out)
    return S

def xg12_matcher(rows, signs):
    try:
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
        from metasec_sign import xg12
    except ImportError:
        return 'metasec_sign not importable — skipped'
    import itertools
    hits = []
    for s in signs:
        g = s['hdrs'].get('x-gorgon')
        if not g:
            continue
        url = s['str']
        q = url.split('?', 1)[1] if '?' in url else url
        try:
            b = bytes.fromhex(g)
        except ValueError:
            continue
        windows = [('whole', b)]
        if len(b) == 26:
            windows.append(('cipher16', b[7:23]))
        for off in range(5):
            windows.append((f'w{off}', b[7 + off:7 + off + 12]))
        ts = None
        kh = s['hdrs'].get('x-khronos')
        try:
            ts = int(kh)
        except (TypeError, ValueError):
            pass
        cand = {'0': 0}
        if ts:
            cand.update({'ts_s': ts, 'ts_s-1': ts - 1, 'ts_s+1': ts + 1})
        for (na, sa), (nb, sb), ver, (wl, wb) in itertools.product(
                cand.items(), cand.items(), [1, 2, 3, 4, 5, 7, 8], windows):
            try:
                if xg12(q.encode(), b'', sa, sb, version=ver) == wb:
                    hits.append({'url': url[:80], 'sa': na, 'sb': nb,
                                 'ver': ver, 'win': wl})
            except Exception:
                pass
    return hits

def report(path, S, out):
    print(f'=== {os.path.basename(path)} — {S["events"]} events ===')
    print('histogram:', json.dumps(S['histogram']))
    print(f'ka calls: {S["ka_total"]}  ops: {json.dumps(S["ka_ops"])}'
          + (f'  (unpaired native rets: {S["ka_unpaired_native"]})'
             if S['ka_unpaired_native'] else ''))
    print(f'sign calls (0x3000001): {S["sign_calls"]}')
    print(f'xgtap fired: {S["xgtap_fired"]}'
          + (f'  sites: {json.dumps(S["xgtap_sites"])}' if S['xgtap_sites'] else ''))
    if S.get('cryptap_hits'):
        print('cryptap:', json.dumps(S['cryptap_hits']))
    if S.get('fio_paths'):
        print('fio paths:', json.dumps(S['fio_paths']))
    if S.get('svc_nrs'):
        print('svctap nr:', json.dumps(S['svc_nrs']))
    if S.get('plttap_fn'):
        print('plttap fn:', json.dumps(S['plttap_fn']))
    for s in S['_signs'][:8]:
        hh = {k: str(v)[:44] for k, v in s['hdrs'].items()
              if k in HDRS or 'gorgon' in k or 'argus' in k}
        print(f"  sign: {s['str'][:90]}")
        if hh:
            print(f"        {hh}")
    for o in S.get('_oracle', [])[:20]:
        if o.get('step') == 'sign':
            hh = {k: str(v)[:44] for k, v in zip(
                (o.get('hdrs') or [])[::2], (o.get('hdrs') or [])[1::2])}
            print(f"  oracle sign: {str(o.get('url'))[:80]}")
            print(f"              {hh}")
        else:
            print('  oracle:', json.dumps(o)[:200])
    for e in S['_xgtap_fired'][:24]:
        keys = {k: v for k, v in e.items() if k not in ('ev',)}
        print('  xgtap:', json.dumps(keys)[:300])
    if 'xg12_matches' in S:
        print('xg12 matches:', json.dumps(S['xg12_matches'])[:400])
    print(f'summary written: {out}')

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print('usage: analyze_capture.py <capture.jsonl> [--json out] [--xg12]')
        sys.exit(1)
    p = sys.argv[1]
    want_xg12 = '--xg12' in sys.argv
    summarize(p, want_xg12)
