#!/usr/bin/env python3
"""Standalone driver for the TikTok Pro 48.1.4 metasec signing VM program.

Runs the REAL native wrapper 0xcc16250 (file offset 0x5a250) which feeds
VM program 0x114860 through the ARM interpreter 0xcbe77e8.

Input ABI (verified against real MD5/SHA1 helper reads):
    in[0] = output receiver — program writes inline string objects
            {flags=0xd, len, ptr} (12-byte each) at recv+0
    in[1] = ctx struct — +0x10/+0x14 are raw 32-bit SCALAR slots
            (BE-encoded by the program): +0x10 feeds md5 input #3,
            +0x14 becomes the 4-byte xor key. In production these are
            request scalars (timestamp/nonce), not object pointers.
    in[2] = query/url component string object
    in[3] = body/header component string object
    in[4] = signature-version selector (ladder gates 1..8)

String object layout: {+0 flags (0xd), +4 len, +8 data_ptr} — raw bytes,
NOT the JNI marshaller variant ({size,0,objptr}).

CIPHER — CRACKED BYTE-EXACT (see xg12 below):
    input12 = frag(url) | frag(body) | frag(scalar)      (three 4-byte fields)
    out[i]  = input12[11-i] ^ BE32(in1+0x14)[i % 4]     (reversed xor, key len 4)

    version -> per-field recipe (field order url|body|scalar):
    in4=1   -> md5[:4]                       x3
    in4=2   -> nibswap(md5[:4])              x3
    in4=3   -> (md5[:4] ^ 0x5a)              x3
    in4=4   -> bitrev8(md5[:4])              x3
    in4=5   -> sm3[28:32]                    x3   (scalar field = sm3(BE32(in1+0x10)))
    in4=6   -> degenerate len-only recipe (vestigial, NOT reproduced)
    in4=7   -> x5a(sha256(url)[:4])
             | md5(body)[12:16]
             | bitrev8(BE32(in1+0x10) ^ RC4(hex(md5(BE32(in1+0x14))))[:4])
    in4=8   -> x5a(sha1(url)[:4])
             | LE32(bitrev32(crc32(body)))
             | nibswap(sha256(BE32(in1+0x10)))[:4]

Usage:
    python tools/metasec_sign.py <url> <body> [version] [ctx1] [ctx2]
"""
import sys
sys.path.insert(0, 'tools')
from metasec_emu import Emu, log
from unicorn.arm_const import *

TRAMP_SIGN = 0xcc16250 | 1      # program 0x114860, 5 args
TRAMP_TICKET = 0xcc1ba6c | 1    # program 0x119500, 1 arg (ctx handle)
HELPER_MD5 = 0xae774            # (out, strobj, hexflag)
HELPER_SHA1 = 0xae82c
STR_MOVE = 0xdcde4              # 12-byte {flags,len,ptr} move-assign


def _nib(b):
    return bytes(((x & 0xf) << 4) | (x >> 4) for x in b)


def _x5a(b):
    return bytes(c ^ 0x5a for c in b)


def _br8(b):
    return bytes(int(f'{x:08b}'[::-1], 2) for x in b)


def _br32(x):
    return int(f'{x:032b}'[::-1], 2)


def _sm3(d):
    from cryptography.hazmat.primitives import hashes
    h = hashes.Hash(hashes.SM3())
    h.update(d)
    return h.finalize()


def _rc4(key, n):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xff
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = []
    for _ in range(n):
        i = (i + 1) & 0xff
        j = (j + S[i]) & 0xff
        S[i], S[j] = S[j], S[i]
        out.append(S[(S[i] + S[j]) & 0xff])
    return bytes(out)


def xg12(query, body, scalar_a, scalar_b, version=2):
    """Pure-Python reimplementation of VM program 0x114860's 12-byte output.

    Verified byte-exact against the emulator for versions 1-5, 7, 8 across
    varying inputs and both scalars. Version 6 is a degenerate
    length-only recipe (vestigial) and is not reproduced.

    query, body : bytes — the URL query component and body/header component
    scalar_a    : int   — in[1]+0x10 32-bit slot (hashed as BE32)
    scalar_b    : int   — in[1]+0x14 32-bit slot (BE32 = repeating xor key;
                         for v7 also drives the RC4 key via hex(md5(sc_b)))
    """
    import hashlib
    import struct
    import zlib
    sc_a = scalar_a.to_bytes(4, 'big')
    sc_b = scalar_b.to_bytes(4, 'big')
    if version == 1:
        t = lambda s: hashlib.md5(s).digest()[:4]
        inp = t(query) + t(body) + t(sc_a)
    elif version == 2:
        t = lambda s: _nib(hashlib.md5(s).digest()[:4])
        inp = t(query) + t(body) + t(sc_a)
    elif version == 3:
        t = lambda s: _x5a(hashlib.md5(s).digest()[:4])
        inp = t(query) + t(body) + t(sc_a)
    elif version == 4:
        t = lambda s: _br8(hashlib.md5(s).digest()[:4])
        inp = t(query) + t(body) + t(sc_a)
    elif version == 5:
        t = lambda s: _sm3(s)[28:32]
        inp = t(query) + t(body) + t(sc_a)
    elif version == 7:
        rc4_key = hashlib.md5(sc_b).hexdigest().encode()
        salt_frag = _br8(bytes(a ^ b for a, b in zip(sc_a, _rc4(rc4_key, 4))))
        inp = (_x5a(hashlib.sha256(query).digest()[:4])
               + hashlib.md5(body).digest()[12:16]
               + salt_frag)
    elif version == 8:
        inp = (_x5a(hashlib.sha1(query).digest()[:4])
               + struct.pack('<I', _br32(zlib.crc32(body)))
               + _nib(hashlib.sha256(sc_a).digest())[:4])
    else:
        raise ValueError(f'version {version} not reproduced (v6 is len-only)')
    return bytes(inp[11 - i] ^ sc_b[i % 4] for i in range(12))


class SignEmu(Emu):
    def vstr(self, s):
        """Build a {flags,len,ptr} VM string object."""
        if isinstance(s, str):
            s = s.encode()
        d = self.alloc(len(s) + 8)
        self.wbytes(d, s + b'\0')
        o = self.alloc(0x10)
        self.w32(o + 0, 0xd)
        self.w32(o + 4, len(s))
        self.w32(o + 8, d)
        return o

    def rd_str(self, obj):
        f = self.r32_safe(obj)
        l = self.r32_safe(obj + 4)
        p = self.r32_safe(obj + 8)
        if p and 0 < l < 0x400:
            return self.rbytes_safe(p, l)
        return None

    def sign(self, url, body, scalar_a=0, scalar_b=0, version=8,
             trace_hash=False):
        """Invoke VM program 0x114860. Returns list of result strings."""
        ctx = self.alloc(0x40)
        self.w32(ctx + 0x10, scalar_a)
        self.w32(ctx + 0x14, scalar_b)
        recv = self.alloc(0x80)
        if trace_hash:
            self.add_hook(HELPER_MD5,
                          lambda em: log(
                              f'MD5 in={self.rd_str(em.uc.reg_read(UC_ARM_REG_R1))!r}'))
            self.add_hook(HELPER_SHA1,
                          lambda em: log(
                              f'SHA1 in={self.rd_str(em.uc.reg_read(UC_ARM_REG_R1))!r}'))
            self.add_hook(STR_MOVE,
                          lambda em: log(
                              f'MOVE {em.uc.reg_read(UC_ARM_REG_R0):#x} <- '
                              f'{self.rd_str(em.uc.reg_read(UC_ARM_REG_R1))!r}'))
        self.call(TRAMP_SIGN, recv, ctx, self.vstr(url), self.vstr(body),
                  version)
        outs = []
        for i in range(3):
            o = recv + 0xc * i
            d = self.rd_str(o)
            if d:
                outs.append(d)
        return outs


def main():
    url = sys.argv[1] if len(sys.argv) > 1 else '/aweme/v1/invite/?x=1'
    body = sys.argv[2] if len(sys.argv) > 2 else 'body-payload'
    ver = int(sys.argv[3]) if len(sys.argv) > 3 else 8
    sa = int(sys.argv[4], 0) if len(sys.argv) > 4 else 0x68f3a01c
    sb = int(sys.argv[5], 0) if len(sys.argv) > 5 else 0x7c12b3e8
    e = SignEmu()
    e.run_init()
    e.call(e.exports['JNI_OnLoad'] | 1, e.javavm, 0)
    # anti-tamper bail stub: turn the deliberate-crash path into a nop
    e.wbytes(0xccaf540, b'\x70\x47')
    outs = e.sign(url, body, sa, sb, ver, trace_hash=True)
    log(f'version={ver} outputs={[o.hex() for o in outs]}')
    if ver in (1, 2, 3, 4, 5, 7, 8):
        py = xg12(url.encode(), body.encode(), sa, sb, ver)
        log(f'pure-python xg12={py.hex()} '
            f'{"MATCH" if outs and outs[0] == py else "DIFF"}')


if __name__ == '__main__':
    main()
