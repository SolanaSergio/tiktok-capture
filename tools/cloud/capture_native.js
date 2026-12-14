// capture_native.js — Frida native-only taps for TikTok Pro metasec.
// No Java bridge required: libc file-IO taps + libmetasec_ov.so
// Interceptor pins (cryptap/xgtap/plttap/svctap) + guest-state dumps.
// Loaded as a SECOND script alongside capture_signs.js so native data
// still flows when the Java bridge is unavailable (AttachCurrentThread
// failures) or before ART initializes.
'use strict';

function nframeOf(a) {
  try {
    var m = Process.findModuleByAddress(a);
    if (m !== null) return m.name + '+' + a.sub(m.base).toString(16);
  } catch (e) {}
  return a.toString();
}
function nhex(b) {
  if (b === null) return null;
  var u = new Uint8Array(b), s = '';
  for (var i = 0; i < u.length; i++) s += ('0' + u[i].toString(16)).slice(-2);
  return s;
}
function nr32(p) { try { return p.readU32(); } catch (e) { return 0; } }
function np32(v) { return '0x' + (v >>> 0).toString(16); }
function npmem(p, n) {
  try { return nhex(ptr(p.toString()).readByteArray(n)); } catch (e) { return null; }
}
function nrdPath(p) { try { return p.readCString(); } catch (e) { return null; } }

// ---- libc file-IO tap (fio) — path-filtered to .ms*/msdata/metasec ----
(function () {
  var PATH_RE = /(\.ms|msf|sdi|msdata|metasec|secdevice)/i;
  var fMap = {};
  var fLogged = 0;
  function pathOk(s) { return s !== null && PATH_RE.test(s); }
  try {
    ['openat', '__openat', 'open', '__open', 'open64', '__open_2'].forEach(function (nm) {
      var a = Module.findExportByName('libc.so', nm);
      if (a === null) return;
      var pathArg = (nm.indexOf('openat') >= 0) ? 1 : 0;
      Interceptor.attach(a, {
        onEnter: function (x) {
          var s = nrdPath(x[pathArg]);
          this.p = pathOk(s) ? s : null;
        },
        onLeave: function (r) {
          var fd = r.toInt32();
          if (fd < 0) return;
          if (this.p !== null) {
            fMap[fd] = this.p;
            var ev = { ev: 'fio', op: 'open', path: this.p, fd: fd };
            if (/\.ms[pf]/.test(this.p)) {
              try {
                ev.bt = Thread.backtrace(this.context, Backtracer.ACCURATE)
                  .map(function (a) { return nframeOf(a); }).slice(0, 12);
              } catch (e) {}
            }
            send(ev);
          } else if (fMap[fd] !== undefined) {
            delete fMap[fd];
          }
        }
      });
    });
    ['read', 'write', 'pread', 'pread64', 'pwrite', 'pwrite64',
     '__pread64', '__pread64_chk', '__read_chk', '__write_chk',
     'readv', 'writev'].forEach(function (nm) {
      var a = Module.findExportByName('libc.so', nm);
      if (a === null) return;
      Interceptor.attach(a, {
        onEnter: function (x) {
          var fd = x[0].toInt32();
          if (fMap[fd] === undefined || fLogged > 600) return;
          var n = x[2].toInt32();
          if (n > 0x4000) n = 0x4000;
          this.f = fd; this.n = n; this.b = x[1];
          if (nm.indexOf('write') >= 0 || nm.indexOf('pwrite') >= 0) {
            this.h = null;
            try { this.h = nhex(x[1].readByteArray(Math.min(n, 96))); } catch (e) {}
          }
        },
        onLeave: function (r) {
          if (this.f === undefined) return;
          fLogged++;
          var h = this.h;
          if (h === undefined && r.toInt32() > 0) {
            try { h = nhex(this.b.readByteArray(Math.min(r.toInt32(), 96))); } catch (e) {}
          }
          send({ ev: 'fio', op: nm, path: fMap[this.f], fd: this.f,
                 n: this.n, ret: r.toInt32(), head: h });
        }
      });
    });
    ['close', '__close'].forEach(function (nm) {
      var ca = Module.findExportByName('libc.so', nm);
      if (ca === null) return;
      Interceptor.attach(ca, {
        onEnter: function (x) {
          var fd = x[0].toInt32();
          if (fMap[fd] !== undefined) delete fMap[fd];
        }
      });
    });
    ['socket', 'accept', 'accept4', 'dup', 'eventfd', 'eventfd2',
     'memfd_create', 'timerfd_create'].forEach(function (nm) {
      var a = Module.findExportByName('libc.so', nm);
      if (a === null) return;
      Interceptor.attach(a, {
        onLeave: function (r) {
          var fd = r.toInt32();
          if (fd >= 0 && fMap[fd] !== undefined) delete fMap[fd];
        }
      });
    });
    var fpMap = {};
    var fop = Module.findExportByName('libc.so', 'fopen');
    if (fop !== null) {
      Interceptor.attach(fop, {
        onEnter: function (x) { this.p = nrdPath(x[0]); },
        onLeave: function (r) {
          if (r.isNull() || this.p === null) return;
          if (!/\.ms[pf]|msdata|mssdk/.test(this.p)) return;
          fpMap[r.toString()] = this.p;
          send({ ev: 'fio', op: 'fopen', path: this.p, fp: r.toString() });
        }
      });
    }
    ['fread', 'fgets', 'fscanf', 'getc', 'fgetc'].forEach(function (nm) {
      var a = Module.findExportByName('libc.so', nm);
      if (a === null) return;
      Interceptor.attach(a, {
        onEnter: function (x) {
          var fp = x[nm === 'fread' ? 3 : 0].toString();
          this.f = fpMap[fp] !== undefined ? { fp: fp, buf: x[0],
            n: nm === 'fread' ? x[1].toInt32() * x[2].toInt32() : 0 } : undefined;
        },
        onLeave: function (r) {
          if (this.f === undefined) return;
          var h = null;
          try { h = nhex(this.f.buf.readByteArray(Math.min(this.f.n || 64, 96))); } catch (e) {}
          send({ ev: 'fio', op: nm, path: fpMap[this.f.fp], head: h, n: this.f.n });
        }
      });
    });
    var fa = Module.findExportByName('libc.so', 'fclose');
    if (fa !== null) {
      Interceptor.attach(fa, {
        onEnter: function (x) { delete fpMap[x[0].toString()]; }
      });
    }
    var mma = Module.findExportByName('libc.so', 'mmap');
    if (mma !== null) {
      Interceptor.attach(mma, {
        onEnter: function (x) {
          var fd = x[4].toInt32();
          this.p = fMap[fd];
          this.l = x[1].toInt32();
        },
        onLeave: function (r) {
          if (this.p === undefined) return;
          send({ ev: 'fio', op: 'mmap', path: this.p, addr: r.toString(), n: this.l,
                 head: nhex(r.readByteArray(Math.min(this.l, 96))) });
        }
      });
    }
    send({ ev: 'hook', msg: 'native fio tap installed' });
  } catch (e) {
    send({ ev: 'hook', msg: 'native fio tap failed: ' + e });
  }
})();

// ---- libmetasec pins — poll for the guest .so, then install ----
var N_DUMPED = false;
function findMetaBase() {
  var ranges = Process.enumerateRanges('r--');
  for (var i = 0; i < ranges.length; i++) {
    var r = ranges[i];
    if (r.file && r.file.path &&
        r.file.path.indexOf('metasec') >= 0 && r.base.and(0xfff).isNull()) {
      try {
        var h = new Uint8Array(r.base.readByteArray(0x14));
        if (h[0] === 0x7f && h[1] === 0x45 && h[2] === 0x4c && h[3] === 0x46) {
          return r.base;
        }
      } catch (e) {}
    }
  }
  try {
    var m = Process.findModuleByName('libmetasec_ov.so');
    if (m !== null) return m.base;
  } catch (e) {}
  return null;
}

function installMetaTaps(base) {
  send({ ev: 'memdump', msg: 'native guest base=' + base });
  function hdr(p) { try { return nhex(p.readByteArray(16)); } catch (e) { return null; } }
  function offOf(lr) {
    try { return '+0x' + lr.sub(base).toString(16); } catch (e) { return String(lr); }
  }

  // crypto tap
  var CT_VA = [0xd6a9c, 0xd6ba8, 0xd69b0, 0xdcbe6, 0x46938, 0x468b8,
               0x5dd00, 0xc49e8, 0xdcdfa, 0xdcbda];
  CT_VA.forEach(function (va) {
    try {
      Interceptor.attach(base.add(va), {
        onEnter: function (x) {
          var k = null, inp = null;
          try { k = hdr(ptr(x[0].toString())); } catch (e) {}
          try { inp = hdr(ptr(x[2].toString())); } catch (e) {}
          var st = [];
          try {
            var sp = this.context.sp;
            for (var i = 0; i < 4; i++) st.push(nr32(sp.add(4 * i)));
          } catch (e) {}
          send({ ev: 'cryptap', va: va,
                 r: [x[0].toString(), x[1].toString(), x[2].toString(),
                     x[3].toString()],
                 key: k, inp: inp, st: st.map(String) });
        }
      });
    } catch (e) {}
  });
  send({ ev: 'cryptap', msg: 'tap installed on ' + CT_VA.length });

  // xg pins
  try {
    Interceptor.attach(base.add(0x5a250), {
      onEnter: function (x) {
        send({ ev: 'xgtap', site: 'xg12-entry',
               in: [x[0].toString(), x[1].toString(), x[2].toString(),
                    x[3].toString()],
               in1_10: npmem(ptr(x[1].toString()).add(0x10), 4),
               in1_14: npmem(ptr(x[1].toString()).add(0x14), 4),
               st: [nr32(this.context.sp), nr32(this.context.sp.add(4)),
                    nr32(this.context.sp.add(8)), nr32(this.context.sp.add(12)),
                    nr32(this.context.sp.add(16)), nr32(this.context.sp.add(20))].map(String),
               in0m: npmem(x[0], 32), in1m: npmem(x[1], 64),
               in2m: npmem(x[2], 32) });
      }
    });
    send({ ev: 'xgtap', msg: 'xg12 installed' });
  } catch (e) { send({ ev: 'xgtap', msg: 'xg12 failed: ' + e }); }
  try {
    Interceptor.attach(base.add(0x5ba6c), {
      onEnter: function (x) {
        send({ ev: 'xgtap', site: 'ctx-scalars',
               r: [x[0].toString(), x[1].toString(), x[2].toString(),
                   x[3].toString()],
               r0_10: npmem(ptr(x[0].toString()).add(0x10), 4),
               r0_14: npmem(ptr(x[0].toString()).add(0x14), 4),
               r0m: npmem(x[0], 48) });
      }
    });
    send({ ev: 'xgtap', msg: 'ctx-scalars installed' });
  } catch (e) { send({ ev: 'xgtap', msg: 'ctx failed: ' + e }); }
  [0xae774, 0xae82c].forEach(function (va) {
    try {
      Interceptor.attach(base.add(va), {
        onEnter: function (x) {
          send({ ev: 'xgtap', site: 'ticket-' + va.toString(16),
                 r: [x[0].toString(), x[1].toString(), x[2].toString(),
                     x[3].toString()],
                 a0: npmem(x[0], 64), a1: npmem(x[1], 64),
                 a2: npmem(x[2], 64) });
        },
        onLeave: function (r) {
          send({ ev: 'xgtap', site: 'ticket-ret-' + va.toString(16),
                 ret: r.toString(), retm: npmem(r, 96) });
        }
      });
    } catch (e) {}
  });
  send({ ev: 'xgtap', msg: 'ticket installed' });

  // PLT taps
  var PLT = { fopen: 0x13f50, fread: 0x13f74, stat: 0x13ee4,
              access: 0x1422c, opendir: 0x13d04, readdir: 0x13d10,
              lstat: 0x13e84, fstatat: 0x13dd0, fstat: 0x13f2c,
              close: 0x13f38, read: 0x141cc, munmap: 0x13e3c,
              mkdir: 0x14244, unlink: 0x14238, rename: 0x14250 };
  var guestFp = {};
  var plttapAgg = {};
  setInterval(function () {
    var live = {};
    for (var k in plttapAgg) live[k] = plttapAgg[k];
    if (Object.keys(live).length)
      send({ ev: 'plttap-agg', counts: live });
  }, 10000);
  Object.keys(PLT).forEach(function (nm) {
    try {
      Interceptor.attach(base.add(PLT[nm]), {
        onEnter: function (x) {
          var a0 = x[0];
          var path = null;
          if (nm === 'fopen' || nm === 'stat' || nm === 'lstat' ||
              nm === 'access' || nm === 'opendir' || nm === 'mkdir' ||
              nm === 'unlink' || nm === 'fstatat') {
            try { path = a0.readCString(); } catch (e) {}
            this.path = path;
          } else if (nm === 'fread' || nm === 'close' || nm === 'read') {
            path = guestFp[a0.toString()];
            this.fp = a0.toString();
          }
          var ev = { ev: 'plttap', fn: nm, at: offOf(this.context.lr) };
          if (path) ev.path = path;
          if (nm === 'fread') { ev.n = x[1].toInt32() * x[2].toInt32(); this.buf = x[0]; }
          // aggregate: non-ms paths flood (56k+/cycle on ARM) — only
          // ms-path events ship individually, the rest are counted
          // per (fn, lr-site) and flushed periodically as plttap-agg.
          if (!path || !/msdata|mssdk|\.ms[pf]/.test(path)) {
            var ak = nm + '@' + ev.at;
            plttapAgg[ak] = (plttapAgg[ak] || 0) + 1;
            return;
          }
          send(ev);
        },
        onLeave: function (r) {
          if (this.path !== undefined && this.path !== null &&
              /msdata|mssdk|\.ms[pf]/.test(this.path)) {
            guestFp[r.toString()] = this.path;
          }
              if (this.buf !== undefined) {
                var h = null;
                try { h = nhex(this.buf.readByteArray(48)); } catch (e) {}
                var fdp = guestFp[this.fp];
                if (fdp && /msdata|mssdk|\.ms[pf]/.test(fdp))
                  send({ ev: 'plttap', fn: 'fread-data', path: fdp, head: h });
              }
          if (nm === 'close' && this.fp !== undefined) delete guestFp[this.fp];
        }
      });
    } catch (e) {}
  });
  send({ ev: 'plttap', msg: 'installed ' + Object.keys(PLT).length });

  // svc trampoline tap: ARM svc at base+0xece3c, r7=nr, lr names caller
  var svcFd = {};
  var SVC_OPEN = { 5: 1, 322: 1 }, SVC_PATHA = { 33: 1, 195: 1, 196: 1,
    10: 1, 38: 1, 39: 1, 40: 1, 85: 1, 397: 1, 334: 1 };
  var SVC_READ = { 3: 1, 17: 1, 180: 1, 197: 1 }, SVC_CLOSE = 6;
  var SVC_NRNAME = { 3: 'read', 4: 'write', 5: 'open', 6: 'close',
    10: 'unlink', 33: 'access', 38: 'rename', 39: 'mkdir',
    40: 'rmdir', 85: 'readlink', 91: 'munmap', 192: 'mmap2',
    195: 'stat64', 196: 'lstat64', 197: 'fstat64', 217: 'getdents64',
    281: 'epollw', 322: 'openat', 334: 'faccessat', 384: 'getrandom',
    397: 'statx' };
  try {
    Interceptor.attach(base.add(0xece3c), {
      onEnter: function (x) {
        var nr = this.context.r7.toInt32();
        var at = offOf(this.context.lr);
        var ev = { ev: 'svctap', nr: nr, at: at,
                   nm: SVC_NRNAME[nr] || 'nr' + nr };
        if (SVC_OPEN[nr] || SVC_PATHA[nr]) {
          try { this.path = x[0].readCString(); ev.path = this.path; } catch (e) {}
        } else if (SVC_READ[nr]) {
          var fd = x[0].toInt32();
          ev.fd = fd;
          if (svcFd[fd]) ev.path = svcFd[fd];
          if (nr === 3) { this.rbuf = x[1]; this.rn = x[2].toInt32(); }
        } else if (nr === SVC_CLOSE) {
          var cfd = x[0].toInt32();
          if (svcFd[cfd]) { ev.fd = cfd; ev.path = svcFd[cfd]; }
          delete svcFd[cfd];
        } else {
          ev.a = [x[0].toString(), x[1].toString(), x[2].toString()];
        }
        send(ev);
      },
      onLeave: function (r) {
        var fd = r.toInt32();
        if (fd >= 0 && this.path !== undefined && this.path !== null &&
            /\.ms[pf]|msdata|mssdk/.test(this.path)) {
          svcFd[fd] = this.path;
        }
        if (this.rbuf !== undefined) {
          var h = null;
          try { h = nhex(this.rbuf.readByteArray(Math.min(this.rn, 48))); } catch (e) {}
          send({ ev: 'svctap', nm: 'read-data', at: offOf(this.context.lr),
                 head: h, n: this.rn });
        }
      }
    });
    send({ ev: 'svctap', msg: 'installed' });
  } catch (e) { send({ ev: 'svctap', msg: 'failed: ' + e }); }

  // JNI-entry tap: EVERY k.a() op passes through MS.a at module offset
  // 0xb88c1 (emu VA 0xcc748c1 − emu BASE 0x0CBBC000) with
  // (env, cls, jint op, jint 0, jlong handle, jstring, jobject). Java
  // bridge is dead on this stack, so this IS the ka/msb log — op in r2,
  // 64-bit handle + jstring + jobject on the stack. env fns decode the
  // jstring + String[] return via the shared JNIEnv vtable.
  var jniTab = null, jniF = {};
  function jcall(idx, ret, args) {
    var key = 'i' + idx;
    if (jniF[key] === undefined) {
      try {
        jniF[key] = new NativeFunction(jniTab.add(idx * 4).readPointer(),
                                       ret, args);
      } catch (e) { jniF[key] = null; }
    }
    return jniF[key];
  }
  function jstrRead(env, js) {
    try {
      var g = jcall(169, 'pointer', ['pointer', 'pointer', 'pointer']);
      if (g === null) return null;
      var c = g(env, js, NULL);
      if (c.isNull()) return null;
      var s = c.readCString();
      var rel = jcall(170, 'void', ['pointer', 'pointer', 'pointer']);
      if (rel !== null) rel(env, js, c);
      return s;
    } catch (e) { return null; }
  }
  function newJStr(env, s) {
    var f = jcall(167, 'pointer', ['pointer', 'pointer']);  // NewStringUTF
    if (f === null) return null;
    return f(env, Memory.allocUtf8String(s));
  }
  function emptyStrArr(env) {
    try {
      var fc = jcall(6, 'pointer', ['pointer', 'pointer']);  // FindClass
      var ca = fc(env, Memory.allocUtf8String('[Ljava/lang/String;'));
      var na = jcall(172, 'pointer',
                     ['pointer', 'pointer', 'int', 'pointer']);
      return na(env, ca, 0, NULL);                            // NewObjectArray
    } catch (e) { return null; }
  }
  function jarrDec(env, arr) {
    if (arr === null || arr.isNull()) return null;
    var gl = jcall(171, 'int', ['pointer', 'pointer']);
    var ge = jcall(173, 'pointer', ['pointer', 'pointer', 'int']);
    if (gl === null || ge === null) return null;
    var n = gl(env, arr);
    if (n < 0 || n > 64) return null;
    var out = [];
    for (var i = 0; i < n; i++) out.push(jstrRead(env, ge(env, arr, i)));
    return out;
  }
  // ---- inline native oracle ----
  // The app dies ~12 s into every ARM cycle (ChromiumNet SIGILL from the
  // never-delivered zoin libs) and natural sign traffic needs ~350 s of
  // uptime (first 0x3000001 landed at t+354.6 s on x86) — so natural
  // capture is impossible on redroid-arm. Instead, piggyback on the FIRST
  // natural MS.a call (correct thread + JNIEnv; the frida Java bridge is
  // dead here, so there is no other thread-safe way in) and drive a
  // controlled k.a matrix: 0x4000001 init -> 0x4000002 handle mint ->
  // 0x3000001 sign xN. The sign calls hit the xgtap pins (xg12 entry,
  // ctx scalars, ticket builders) — Phase 1.
  var ORACLE = { ran: false, busy: false };
  var ORA_INIT_JSON =
    '["473824","","","25jAfF+eK2eU7n1mqhjI7+AUOsdZTP6s9hTqGk4+2DdiXrgs' +
    'tkhCs0OebHcS7lkcAPbMHTV1/W5mfBfQVEYwEbBGSdflAkK9yA2rdGwUlealrd6EO' +
    'HVblFLC9zpuvJ5MS93YHTLHAwGUa+nYTObs8N3Vs6Y4iUJvj1w1SOVUMylxaxmgt+' +
    'x+IOi1u43GYcmORkwDdh4DwxMaaDSY246GQH1JBW3hfM0bFZqmoC2gAiCil2gXmfs' +
    'nprzRbW5e3TyzjzbtSuYZsFXDl2wBmkGD0ODQkPfTks407DHtLPEdB0NiiGjSdGJZ' +
    'cRE6eX689ScV4DWByKIZi8vxElFfb4fO5Bo9/sfV/XNtRb7pOTd7a72OoBiTHbl4Z' +
    'wcPjcuueM2/NB0pexjAP0OH7vx7UjXemDlGezk=","v05.03.04-alpha.2","goo' +
    'gleplay","","","","","0","0","5",[],["ms_settings_android","5d3a57' +
    '922d5da57e49f3625d79d0d4669632612f6582c496d8487843468bbb85fcbe5f7' +
    '1fde92348b08d9efdd9971c3040dcbab55c2b2843"]]';
  function oraUrls() {
    var fx = '&_rticket=' + Math.floor(Date.now() / 1000) + '000';
    var b = 'https://api16-normal-c-useast2a.tiktokv.com/aweme/v1/user/' +
            '?device_platform=android&aid=473824';
    return [
      b + fx,            // S1
      b + fx,            // S2 (byte-identical -> determinism / nonce check)
      b + fx + '&z=0',   // V1 (single-char mutation -> avalanche)
      'https://api16-normal-c-useast2a.tiktokv.com/aweme/v1/feed/' +
        '?device_platform=android&aid=473824' + fx,   // C1 (different path)
      'https://api-boot.tiktokv.com/tiktok/v1/hybrid/ab/' +
        '?device_platform=android&aid=473824' + fx,  // C2 (different host)
      b + fx + '&z=1'    // V2
    ];
  }
  function runOracle(env, cls) {
    if (ORACLE.busy || ORACLE.ran) return;
    ORACLE.busy = true;
    try {
      var msA = new NativeFunction(base.add(0xb88c1), 'pointer',
          ['pointer', 'pointer', 'int', 'int', 'uint64', 'pointer',
           'pointer']);
      // ---- JNI-roundtrip call path ----
      // Direct NativeFunction calls fault with SIGILL (caller-context
      // check: our return address is frida memfd, not art/libart). Call
      // MS.a through art itself instead: GetStaticMethodID(MS, "a") +
      // CallStaticObjectMethodA — the native entry then sees art's own
      // jni_trampoline as its caller. cls (the in-flight call's jclass)
      // IS com.bytedance.mobsec.metasec.ov.MS for a static MS.a call.
      var gsmid = jcall(113, 'pointer',
                        ['pointer', 'pointer', 'pointer', 'pointer']);
      var csoa = jcall(116, 'pointer',
                       ['pointer', 'pointer', 'pointer', 'pointer']);
      var msName = Memory.allocUtf8String('a');
      var msSig = Memory.allocUtf8String(
          '(IIJLjava/lang/String;Ljava/lang/Object;)Ljava/lang/Object;');
      var mid = null;
      try { mid = gsmid(env, cls, msName, msSig); } catch (e) {}
      send({ ev: 'oracle', step: 'mid', mid: mid === null ? 'null' : String(mid) });
      var mkArr = jcall(176, 'pointer', ['pointer', 'int']);   // NewByteArray
      var setArr = jcall(208, 'void',
                        ['pointer', 'pointer', 'int', 'int', 'pointer']);
      function callJNI(op, i1, handle, str, obj) {
        var jv = Memory.alloc(40);
        jv.writeU32(op);
        jv.add(8).writeU32(i1);
        jv.add(16).writeS64(handle);
        jv.add(24).writePointer(str === null ? NULL : str);
        jv.add(32).writePointer(obj === null ? NULL : obj);
        return csoa(env, cls, mid, jv);
      }
      function callNative(op, i1, handle, str, obj) {
        return msA(env, cls, op, i1, handle, str === null ? NULL : str,
                   obj === null ? NULL : obj);
      }
      // L0: direct native call — replicates the natural 0x1000001 shape
      // minus obj (mechanics test; expected to fault if caller-checked)
      try {
        var r0 = callNative(0x1000001, 0, 0, newJStr(env, 'd0088c'), null);
        send({ ev: 'oracle', step: 'L0-native', ret: String(r0),
               str: jstrRead(env, r0) });
      } catch (e) {
        send({ ev: 'oracle', step: 'L0-native', err: String(e) });
      }
      if (mid !== null && !mid.isNull()) {
        // L1: JNI roundtrip sealed decode ('d0088c' -> ".msdata"),
        // full natural shape incl. the byte[] cipher obj
        try {
          var ba = mkArr(env, 7);
          var cbuf = Memory.alloc(7);
          cbuf.writeByteArray([0x3b, 0x3f, 0x50, 0x48, 0x06, 0x60, 0x66]);
          setArr(env, ba, 0, 7, cbuf);
          var r1 = callJNI(0x1000001, 0, 0, newJStr(env, 'd0088c'), ba);
          send({ ev: 'oracle', step: 'L1-decode', ret: String(r1),
                 str: jstrRead(env, r1) });
        } catch (e) {
          send({ ev: 'oracle', step: 'L1-decode', err: String(e) });
        }
        // L2: JSON init via JNI roundtrip
        try {
          var r2 = callJNI(0x4000001, 0, 0, newJStr(env, ORA_INIT_JSON),
                           null);
          send({ ev: 'oracle', step: 'L2-init', ret: String(r2) });
        } catch (e) {
          send({ ev: 'oracle', step: 'L2-init', err: String(e) });
        }
        // L3: mint the sign handle
        var hval = 0;
        try {
          var r3 = callJNI(0x4000002, 0, 0, newJStr(env, '473824'), null);
          try { hval = r3.add(8).readS64(); } catch (e) {}
          send({ ev: 'oracle', step: 'L3-mint', ret: String(r3),
                 handle: String(hval) });
        } catch (e) {
          send({ ev: 'oracle', step: 'L3-mint', err: String(e) });
        }
        if (hval) {
          var urls = oraUrls();
          var empty = emptyStrArr(env);
          for (var i = 0; i < urls.length; i++) {
            try {
              var r4 = callJNI(0x3000001, 0, hval, newJStr(env, urls[i]),
                               empty);
              send({ ev: 'oracle', step: 'sign', url: urls[i],
                     hdrs: jarrDec(env, r4) });
            } catch (e) {
              send({ ev: 'oracle', step: 'sign-err', url: urls[i],
                     err: String(e) });
            }
          }
          ORACLE.ran = true;
          send({ ev: 'oracle', step: 'done' });
        }
      }
    } catch (e) {
      send({ ev: 'oracle', step: 'error', err: String(e) });
    }
    ORACLE.busy = false;
  }
  try {
    // 0xb88c1 = MS.a JNI entry as a MODULE OFFSET (Thumb bit in bit0).
    // The original tap used base.add(0xcc748c1) — that's the EMULATOR VA
    // (BASE 0x0CBBC000 + 0xB88C1), never rebased: it hooked a random page
    // ~213MB past the module, which "installed" but never fired.
    Interceptor.attach(base.add(0xb88c1), {
      onEnter: function (x) {
        var sp = this.context.sp;
        var lo = nr32(sp), hi = nr32(sp.add(4));
        var handle = hi * 0x100000000 + lo;
        var jstr = ptr(np32(nr32(sp.add(8))));
        var jobj = ptr(np32(nr32(sp.add(12))));
        var env = x[0];
        if (jniTab === null) {
          try { jniTab = env.readPointer(); } catch (e) {}
        }
        this.env = env; this.jstr = jstr;
        var s = jstr.isNull() ? null : jstrRead(env, jstr);
        send({ ev: 'ka', op: this.context.r2.toInt32(),
               i1: this.context.r3.toInt32(),
               handle: String(handle), hhex: '0x' + handle.toString(16),
               str: s, jobj: jobj.toString(),
               at: offOf(this.context.lr) });
        // piggyback: first natural call = the only thread-safe window to
        // drive the controlled matrix (Java bridge dead on this backend)
        if (!ORACLE.ran && !ORACLE.busy) {
          try { runOracle(x[0], x[1]); } catch (e) {
            send({ ev: 'oracle', step: 'trigger-err', err: String(e) });
          }
        }
      },
      onLeave: function (r) {
        // decode String[] / Long returns via env fns (vtable idx 171/173/169)
        var env = this.env;
        var out = { ev: 'ka-ret', ret: r.toString() };
        try {
          if (!r.isNull() && jniTab !== null) {
            var gl = jcall(171, 'int', ['pointer', 'pointer']);
            var ge = jcall(173, 'pointer', ['pointer', 'pointer', 'int']);
            if (gl !== null && ge !== null && env !== null) {
              var envp = ptr(env.toString());
              var n = gl(envp, r);
              if (n >= 0 && n < 64) {
                var arr = [];
                for (var i = 0; i < n; i++) {
                  var el = ge(envp, r, i);
                  arr.push(jstrRead(envp, el));
                }
                out.arr = arr;
              }
            }
          }
        } catch (e) {}
        send(out);
      }
    });
    send({ ev: 'ka', msg: 'jni-entry tap installed' });
  } catch (e) { send({ ev: 'ka', msg: 'jni-entry tap failed: ' + e }); }

  // registry head + nodes (raw, decoded offline)
  try {
    var mbase = base.add(0x13f42c);
    send({ ev: 'regmap', base: String(mbase),
           head: nhex(mbase.readByteArray(0x40)) });
    var nodes = [], seen = {};
    [nr32(mbase), nr32(mbase.add(4))].forEach(function (root) {
      var stack = [root];
      while (stack.length && nodes.length < 64) {
        var n = stack.pop() >>> 0;
        if (n === 0 || seen[n] || n < 0x10000) continue;
        seen[n] = 1;
        var np = ptr(np32(n));
        var raw;
        try { raw = nhex(np.readByteArray(0x20)); }
        catch (e) { continue; }
        var l = nr32(np), rr = nr32(np.add(4));
        nodes.push({ addr: np32(n), raw: raw });
        if (l > 0x10000) stack.push(l);
        if (rr > 0x10000) stack.push(rr);
      }
    });
    send({ ev: 'regmap-nodes', nodes: nodes });
    // config object + .data/.bss segment
    send({ ev: 'cfg', data: nhex(base.add(0x1403e8).readByteArray(0x400)) });
    var seg2 = base.add(0x1306c0), SZ = 0xfa7c, CH = 0x4000;
    for (var c = 0; c < SZ; c += CH) {
      var n2 = Math.min(CH, SZ - c);
      send({ ev: 'seg2', off: '0x' + c.toString(16),
             data: nhex(seg2.add(c).readByteArray(n2)) });
    }
  } catch (e) { send({ ev: 'memdump', msg: 'native dump failed: ' + e }); }
  send({ ev: 'memdump', msg: 'native done' });
}

var nPoll = setInterval(function () {
  if (N_DUMPED) { clearInterval(nPoll); return; }
  var base = findMetaBase();
  if (base !== null) {
    N_DUMPED = true;
    try { installMetaTaps(base); } catch (e) {
      send({ ev: 'memdump', msg: 'installMetaTaps failed: ' + e });
    }
    clearInterval(nPoll);
  }
}, 500);
setTimeout(function () { clearInterval(nPoll); }, 120000);
send({ ev: 'hook', msg: 'native agent loaded' });
