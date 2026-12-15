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

  // crypto tap — every target is Thumb (dev hooks file documents this:
  // `hookAddr(base, off) = base.add(off | 1)`; the crypto descriptor array
  // itself holds odd values dcdfb/5dd01/dcbe7/...). Hooking even = ARM-mode
  // trampoline = SIGILL the moment the function is called — that is what
  // killed every synthetic oracle call and all cryptap/xgtap hits.
  var CT_VA = [0xd6a9d, 0xd6ba9, 0xd69b1, 0xdcbe7, 0x46939, 0x468b9,
               0x5dd01, 0xc49e9, 0xdcdfb, 0xdcbdb];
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
          // cryptap hits only ever run on metasec threads — oracle
          // trigger (no-op until vm+gcls captured, gated after that)
          tryWorkerOracle(this.threadId);
        }
      });
    } catch (e) {}
  });
  send({ ev: 'cryptap', msg: 'tap installed on ' + CT_VA.length });

  // xg pins
  try {
    Interceptor.attach(base.add(0x5a251), {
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
    Interceptor.attach(base.add(0x5ba6d), {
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
  [0xae775, 0xae82d].forEach(function (va) {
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
        // worker-thread oracle trigger (see tryWorkerOracle): .msdata
        // openat runs on a metasec thread whose TLS the dispatch needs
        if (this.path !== undefined && this.path !== null &&
            /msdata|mssdk/.test(this.path)) {
          tryWorkerOracle(this.threadId);
        }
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
      var sc = fc(env, Memory.allocUtf8String('java/lang/String'));
      var na = jcall(172, 'pointer',
                     ['pointer', 'int', 'pointer', 'pointer']);
      return na(env, 0, sc, NULL);      // NewObjectArray(len, elemClass, init)
    } catch (e) { return null; }
  }
  function P(x) { return (x === null || x === undefined) ? NULL : x; }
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
  // v4: two execution contexts, one run.
  //  (a) piggyback inline (inside the natural call's onEnter) — known to
  //      SIGILL on every op incl. JNI-roundtrip calls.
  //  (b) deferred on frida's JS thread: capture the JavaVM from the
  //      natural env, global-ref the MS jclass, AttachCurrentThread on
  //      the JS thread, and drive the matrix there — no in-flight call,
  //      different thread. If (a) faults but (b) works, the fault is
  //      nested-call/reentrancy, not the call itself.
  // A global exception handler records the SIGILL pc for whichever path
  // faults, so the trap site is identified either way.
  var ORACLE = { ran: false, busy: false, vm: null, gcls: null,
                 env0: null, tried: false };
  var INSIGN = 0;   // >0 while a 0x3000001 call is in flight
  try {
    Process.setExceptionHandler(function (d) {
      try {
        var c = d.context || {};
        send({ ev: 'oracle-xcp', type: d.type,
               pc: c.pc ? String(c.pc) : null,
               lr: c.lr ? String(c.lr) : null,
               sp: c.sp ? String(c.sp) : null,
               mem: d.memory ? String(d.memory.address) : null });
      } catch (e) {}
      return false;
    });
  } catch (e) {}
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
  function runOracle(env, cls, tid) {
    if (ORACLE.busy || ORACLE.ran || ORACLE.tried) return;
    ORACLE.busy = true;
    try {
      var msA = new NativeFunction(base.add(0xb88c1), 'pointer',
          ['pointer', 'pointer', 'int', 'int', 'int64', 'pointer',
           'pointer']);
      var mkArr = jcall(176, 'pointer', ['pointer', 'int']);
      var setArr = jcall(208, 'void',
                        ['pointer', 'pointer', 'int', 'int', 'pointer']);
      // I1: sealed decode with the FULL natural shape (byte[] cipher obj
      // — 'd0088c' + Oz9QSAZgZg== -> ".msdata"); proves arg plumbing
      try {
        var ba = mkArr(env, 7);
        var cbuf = Memory.alloc(7);
        cbuf.writeByteArray([0x3b, 0x3f, 0x50, 0x48, 0x06, 0x60, 0x66]);
        setArr(env, ba, 0, 7, cbuf);
        var r1 = msA(env, cls, 0x1000001, 0, 0, newJStr(env, 'd0088c'),
                     ba);
        send({ ev: 'oracle', step: 'I1-decode', ret: String(r1),
               str: jstrRead(env, r1) });
      } catch (e) {
        send({ ev: 'oracle', step: 'I1-decode', err: String(e),
               envT: typeof env, clsT: typeof cls,
               env: String(env), cls: String(cls) });
      }
      // I2: JSON init (natural shape; the calling thread has the TLS the
      // dispatch needs — detached threads fault at 0x4)
      try {
        var r2 = msA(env, cls, 0x4000001, 0, 0,
                     newJStr(env, ORA_INIT_JSON), NULL);
        send({ ev: 'oracle', step: 'I2-init', ret: String(r2) });
      } catch (e) {
        send({ ev: 'oracle', step: 'I2-init', err: String(e) });
      }
      // I3: mint the sign handle
      var hval = 0;
      try {
        var r3 = msA(env, cls, 0x4000002, 0, 0, newJStr(env, '473824'),
                     NULL);
        // r3 is a boxed java.lang.Long as an ART indirect ref (handle) —
        // unbox properly via CallLongMethodA(Long.longValue)
        try {
          var fc2 = jcall(6, 'pointer', ['pointer', 'pointer']);
          var gmid = jcall(33, 'pointer',
                           ['pointer', 'pointer', 'pointer', 'pointer']);
          var clmA = jcall(54, 'int64',
                           ['pointer', 'pointer', 'pointer', 'pointer']);
          var lnCls = fc2(env, Memory.allocUtf8String('java/lang/Long'));
          var lvMid = gmid(env, lnCls, Memory.allocUtf8String('longValue'),
                           Memory.allocUtf8String('()J'));
          hval = clmA(env, r3, lvMid, NULL);
        } catch (e) {
          send({ ev: 'oracle', step: 'unbox-err', err: String(e) });
        }
        send({ ev: 'oracle', step: 'I3-mint', ret: String(r3),
               handle: String(hval) });
      } catch (e) {
        send({ ev: 'oracle', step: 'I3-mint', err: String(e) });
      }
      // I4: controlled sign matrix — these hit the xgtap pins
      if (hval) {
        var urls = oraUrls();
        var empty = emptyStrArr(env);
        // stalker the FIRST sign call: no hooked fn fires inside
        // 0x3000001, so trace every call-target the path executes —
        // the callee list names the cipher producer offline.
        var stalked = false;
        for (var i = 0; i < urls.length; i++) {
          try {
            if (tid && !stalked) {
              stalked = true;
              var tgts = {};
              var baseU = base.toUInt32();
              var rawSent = false;
              Stalker.follow(tid, {
                events: { call: true, block: true },
                onReceive: function (data) {
                  try {
                    if (!rawSent) {
                      rawSent = true;
                      send({ ev: 'st-raw', n: data.byteLength,
                             head: nhex(data.slice(0, 64)) });
                    }
                    var u = new Uint32Array(data);
                    // EvexCallEvent: [type, location, target, depth]
                    for (var o = 0; o + 3 < u.length; o += 4) {
                      var rel = (u[o + 2] - baseU) | 0;
                      var k = '0x' + (rel >>> 0).toString(16);
                      tgts[k] = (tgts[k] || 0) + 1;
                    }
                  } catch (e) {}
                }
              });
              try {
                var r4 = msA(env, cls, 0x3000001, 0, hval,
                             P(newJStr(env, urls[0])), P(empty));
                send({ ev: 'oracle', step: 'sign', url: urls[0],
                       tag: 'stalked', hdrs: jarrDec(env, r4) });
              } finally {
                Stalker.unfollow(tid);
                Stalker.flush();
              }
              // onReceive callbacks are queued on the message loop —
              // they can't run while this synchronous block holds the
              // thread. Emit after a delay so buffered events land first.
              setTimeout(function () {
                var keys = Object.keys(tgts);
                var tot = 0;
                keys.forEach(function (kk) { tot += tgts[kk]; });
                send({ ev: 'signtrace', calls: keys.length, total: tot });
                for (var k = 0; k < keys.length; k += 60) {
                  send({ ev: 'signtrace', sites:
                         keys.slice(k, k + 60).map(function (kk) {
                           return kk + 'x' + tgts[kk]; }) });
                }
              }, 500);
              continue;
            }
            var r4 = msA(env, cls, 0x3000001, 0, hval,
                         P(newJStr(env, urls[i])), P(empty));
            send({ ev: 'oracle', step: 'sign', url: urls[i],
                   hdrs: jarrDec(env, r4) });
          } catch (e) {
            send({ ev: 'oracle', step: 'sign-err', url: urls[i],
                   err: String(e) });
          }
        }
        // POST-body probes: does arg5 carry the request body into
        // field_a/field_b of the gorgon plaintext? Two shapes:
        //  P1 = String[]{body}, P2 = byte[] body (jni arr, not String[])
        try {
          var body = '{"probe":"deadbeef1234"}';
          var na = jcall(172, 'pointer',
                         ['pointer', 'int', 'pointer', 'pointer']);
          var fc = jcall(6, 'pointer', ['pointer', 'pointer']);
          var se = jcall(174, 'void',
                         ['pointer', 'pointer', 'int', 'pointer']);
          var sc = fc(env, Memory.allocUtf8String('java/lang/String'));
          var sa = na(env, 1, sc, NULL);
          se(env, sa, 0, newJStr(env, body));
          var rP1 = msA(env, cls, 0x3000001, 0, hval,
                        P(newJStr(env, urls[0])), P(sa));
          send({ ev: 'oracle', step: 'sign', tag: 'P1-strarr-body',
                 url: urls[0], body: body, hdrs: jarrDec(env, rP1) });
        } catch (e) {
          send({ ev: 'oracle', step: 'sign-err', tag: 'P1',
                 err: String(e) });
        }
        try {
          var body2 = '{"probe":"deadbeef1234"}';
          var bb = mkArr(env, body2.length);
          var bbuf = Memory.alloc(body2.length);
          bbuf.writeByteArray(
            Array.prototype.map.call(body2, function (c) {
              return c.charCodeAt(0); }));
          setArr(env, bb, 0, body2.length, bbuf);
          var rP2 = msA(env, cls, 0x3000001, 0, hval,
                        P(newJStr(env, urls[0])), P(bb));
          send({ ev: 'oracle', step: 'sign', tag: 'P2-bytearr-body',
                 url: urls[0], body: body2, hdrs: jarrDec(env, rP2) });
        } catch (e) {
          send({ ev: 'oracle', step: 'sign-err', tag: 'P2',
                 err: String(e) });
        }
        ORACLE.ran = true;
        send({ ev: 'oracle', step: 'done' });
      }
    } catch (e) {
      send({ ev: 'oracle', step: 'error', err: String(e) });
    }
    ORACLE.busy = false;
    // retry: an early-boot trigger can land inside the app's own fault
    // loop (I2-init "illegal instruction"). Latch `tried` only on a
    // successful run or after 5 attempts; cool down 1.5s between tries.
    ORACLE.attempts = (ORACLE.attempts || 0) + 1;
    ORACLE.lastTry = Date.now();
    if (ORACLE.ran || ORACLE.attempts >= 5) ORACLE.tried = true;
  }
  // worker-thread trigger: call msA on an app's own metasec thread
  // (svctap .msdata opens / cryptap hits run on it) — its TLS is what
  // the dispatch needs. GetEnv yields the thread's live JNIEnv.
  function tryWorkerOracle(tid) {
    try {
      if (ORACLE.ran || ORACLE.busy || ORACLE.tried) return;
      if (ORACLE.lastTry && Date.now() - ORACLE.lastTry < 1500) return;
      if (ORACLE.vm === null || !ORACLE.gcls) return;
      var ge2 = new NativeFunction(
        ORACLE.vm.readPointer().add(6 * 4).readPointer(),
        'int', ['pointer', 'pointer', 'int']);
      var es2 = Memory.alloc(8);
      if (ge2(ORACLE.vm, es2, 0x10006) === 0) {
        var env3 = es2.readPointer();
        send({ ev: 'oracle', step: 'worker-trigger',
               env: env3.toString(), tid: tid });
        runOracle(env3, ORACLE.gcls, tid);
      }
    } catch (e) {}
  }
  try {
    // 0xb88c1 = MS.a JNI entry as a MODULE OFFSET (Thumb bit in bit0).
    // The original tap used base.add(0xcc748c1) — that's the EMULATOR VA
    // (BASE 0x0CBBC000 + 0xB88C1), never rebased: it hooked a random page
    // ~213MB past the module, which "installed" but never fired.
    Interceptor.attach(base.add(0xb88c1), {
      onEnter: function (x) {
        // NB: `this` is NOT shared with onLeave on this frida build —
        // carry per-call state through ORACLE instead (set BEFORE any
        // risky reads so a mid-onEnter fault can't leave it unset).
        var env = x[0];
        ORACLE.cEnv = env;
        ORACLE.cTid = this.threadId;
        ORACLE.cCls = (x[1] !== undefined && x[1] !== null) ? x[1]
                                                          : this.context.r1;
        ORACLE.cOp = this.context.r2.toInt32();
        var sp = this.context.sp;
        var lo = nr32(sp), hi = nr32(sp.add(4));
        var handle = hi * 0x100000000 + lo;
        var jstr = ptr(np32(nr32(sp.add(8))));
        var jobj = ptr(np32(nr32(sp.add(12))));
        if (jniTab === null) {
          try { jniTab = env.readPointer(); } catch (e) {}
        }
        var s = jstr.isNull() ? null : jstrRead(env, jstr);
        // capture VM-scope globals for the deferred oracle: cls as a
        // GLOBAL ref (local dies with the frame) + the JavaVM — natural
        // calls often never return (process dies mid-call), so the
        // oracle cannot rely on an onLeave ever firing.
        if (!ORACLE.gcls || ORACLE.vm === null) {
          try {
            if (!ORACLE.gcls && ORACLE.cCls !== undefined) {
              var gr = jcall(21, 'pointer', ['pointer', 'pointer']); // NewGlobalRef
              if (gr !== null) {
                var g = gr(env, ptr(ORACLE.cCls.toString()));
                if (!g.isNull()) ORACLE.gcls = g;
              }
            }
            if (ORACLE.vm === null) {
              var gv = jcall(219, 'int', ['pointer', 'pointer']);    // GetJavaVM
              if (gv !== null) {
                var vslot = Memory.alloc(8);
                if (gv(env, vslot) === 0) {
                  var vmp = vslot.readPointer();
                  if (!vmp.isNull()) ORACLE.vm = vmp;
                }
              }
            }
            if (ORACLE.firstSeen === undefined)
              ORACLE.firstSeen = Date.now();
          } catch (e) {}
        }
        if (ORACLE.cOp === 0x3000001) INSIGN++;
        send({ ev: 'ka', op: ORACLE.cOp,
               i1: this.context.r3.toInt32(),
               handle: String(handle), hhex: '0x' + handle.toString(16),
               str: s, jobj: jobj.toString(),
               at: offOf(this.context.lr) });
      },
      onLeave: function (r) {
        if (ORACLE.cOp === 0x3000001 && INSIGN > 0) INSIGN--;
        // op-aware ret decode: 0x3000001 -> String[], 0x4000002 -> Long;
        // anything else emits raw (GetArrayLength on non-array faults)
        var env = ORACLE.cEnv;
        var out = { ev: 'ka-ret', ret: r.toString() };
        try {
          if (!r.isNull() && jniTab !== null && env !== undefined &&
              ORACLE.cOp === 0x3000001) {
            var gl = jcall(171, 'int', ['pointer', 'pointer']);
            var ge = jcall(173, 'pointer', ['pointer', 'pointer', 'int']);
            if (gl !== null && ge !== null) {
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
        // piggyback on the natural call's RETURN: the dispatch lock is
        // free and thread state settled — calling the sign op from INSIDE
        // the in-flight call (onEnter) aborts mid-pipeline.
        if (!ORACLE.diag) {
          ORACLE.diag = true;
          send({ ev: 'oracle-diag', cOp: ORACLE.cOp,
                 cCls: ORACLE.cCls === undefined ? 'undef'
                                               : String(ORACLE.cCls),
                 cEnv: ORACLE.cEnv === undefined ? 'undef'
                                                 : String(ORACLE.cEnv),
                 ran: ORACLE.ran, busy: ORACLE.busy, tried: ORACLE.tried });
        }
        if (!ORACLE.ran && !ORACLE.busy && !ORACLE.tried &&
            ORACLE.cEnv !== undefined && ORACLE.cCls !== undefined) {
          try { runOracle(ORACLE.cEnv, ORACLE.cCls, ORACLE.cTid); }
          catch (e) {
            send({ ev: 'oracle', step: 'trigger-err', err: String(e) });
          }
        }
      }
    });
    send({ ev: 'ka', msg: 'jni-entry tap installed' });
  } catch (e) { send({ ev: 'ka', msg: 'jni-entry tap failed: ' + e }); }

  // NOTE: the deferred frida-JS-thread oracle is RETIRED — it attaches
  // via AttachCurrentThread fine, but every msA call faults: metasec's
  // dispatch needs TLS only present on the app's own threads. The
  // working triggers are: (a) worker-thread .msdata openat + GetEnv in
  // svctap onEnter, (b) natural-call onLeave piggyback.

  // sign-path tap: 0x3000001 handler (0x34e08) + its direct callees —
  // sign windows produce ZERO hits on cryptap/xgtap/plttap, so the Argus/
  // gorgon producer is located by seeing which of these fire. All Thumb.
  try {
    var SIGNSITES = [0x34e08, 0x34e9c, 0x614d0, 0xd1930, 0xd0c88,
                     0xd0bb0, 0xd03e0, 0xd0488, 0x2a9a0, 0xd047c, 0xdcdfa];
    var signSeen = {};
    SIGNSITES.forEach(function (off) {
      try {
        Interceptor.attach(base.add(off | 1), {
          onEnter: function () {
            // per-(site,lr) dedupe — shared helpers like 0xdcdfa fire
            // 1000+/cycle; send() on the target thread is expensive.
            var key = off + '@' + offOf(this.context.lr);
            if (INSIGN <= 0 && signSeen[key]) return;
            signSeen[key] = 1;
            send({ ev: 'signtap', off: '0x' + off.toString(16),
                   insign: INSIGN, lr: offOf(this.context.lr),
                   a: [String(this.context.r0), String(this.context.r1),
                       String(this.context.r2), String(this.context.r3)] });
          }
        });
      } catch (e) {
        send({ ev: 'signtap', off: '0x' + off.toString(16),
               msg: 'install failed: ' + e });
      }
    });
    // memcpy/memset/sprintf only while a sign call is in flight — catches
    // the ciphertext copy + hex-encode writes, lr names the producer.
    var SIGNMEM = { memcpy: 0x13d70, memset: 0x13c68, sprintf: 0x13cbc };
    Object.keys(SIGNMEM).forEach(function (nm) {
      try {
        Interceptor.attach(base.add(SIGNMEM[nm]), {
          onEnter: function (x) {
            if (INSIGN <= 0) return;
            var h = null;
            try { h = nhex(x[1].readByteArray(Math.min(x[2].toInt32(), 48))); }
            catch (e) {}
            send({ ev: 'signtap', fn: nm, lr: offOf(this.context.lr),
                   dst: x[0].toString(), n: x[2] ? x[2].toInt32() : 0,
                   src_head: h });
          }
        });
      } catch (e) {}
    });
    send({ ev: 'signtap', msg: 'installed' });
  } catch (e) { send({ ev: 'signtap', msg: 'failed: ' + e }); }

  // vmtap: the 83 VM opcode-handler fns (from metasec-vm-dispatch-map)
  // counted inside vs outside sign windows — the histogram is the sign
  // program's opcode outline; crypto ops in it name the cipher family.
  var VMOPS = [0x2b930,0x2ba8c,0x2bb4c,0x2bbb0,0x2bc14,0x2bd48,0x2bebc,
    0x2bf74,0x2c1e0,0x2c3b0,0x2c46c,0x2c4d4,0x2c540,0x2c664,0x2c71c,
    0x2c85c,0x2c9e4,0x2ca98,0x2caec,0x2cbf4,0x2cc9c,0x2cdb0,0x2cf14,
    0x2d05c,0x2d1a8,0x2d2fc,0x2d3b0,0x2d4f4,0x2d69c,0x2d824,0x2d8e8,
    0x2d9f4,0x2dbb4,0x2dd6c,0x2de3c,0x2deb4,0x2dfd4,0x2e088,0x2e128,
    0x2e300,0x2e498,0x2e630,0x2e654,0x2e720,0x2e9a4,0x2ea6c,0x2ecf8,
    0x2ed54,0x2ee5c,0x2ef4c,0x2f224,0x2f414,0x2f574,0x2f73c,0x2f88c,
    0x2fa28,0x2fc34,0x2fddc,0x2ff60,0x300ac,0x30134,0x303b4,0x30454,
    0x306d0,0x30790,0x309a8,0x30a80,0x30e0c,0x30fa0,0x31244,0x3149c,
    0x316d8,0x3182c,0x3192c,0x31a28,0x31ab4,0x31c04,0x31d2c,0x31e90,
    0x320b4,0x3226c,0x33004,0x346ec];
  var vmtIn = {}, vmtOut = {}, vmtFlushed = false;
  VMOPS.forEach(function (off) {
    try {
      Interceptor.attach(base.add(off | 1), {
        onEnter: function () {
          if (INSIGN > 0) vmtIn[off] = (vmtIn[off] || 0) + 1;
          else vmtOut[off] = (vmtOut[off] || 0) + 1;
        }
      });
    } catch (e) {}
  });
  // interptap: the VM interpreter entry 0x2b7e8 (ARM mode, no |1).
  // Signature: blx r4(ctx, in[], desc_a, desc_b); in[] = trampoline C-args
  // (the sign request block), desc contents decode to program VAs.
  var interptapN = 0;
  try {
    Interceptor.attach(base.add(0x2b7e8), {
      onEnter: function (a) {
        if (INSIGN <= 0 || interptapN >= 24) return;
        interptapN++;
        var ev = { ev: 'interptap', n: interptapN,
          r0: a[0] + '', r1: a[1] + '', r2: a[2] + '', r3: a[3] + '' };
        try {
          var inA = [];
          for (var i = 0; i < 8; i++) inA.push(a[1].add(i * 4).readU32());
          ev.in = inA.map(function (v) { return '0x' + v.toString(16); });
          ev.inD = inA.map(function (v) {
            try {
              var p = ptr(v);
              var b = p.readByteArray(16);
              return b ? Array.prototype.slice.call(new Uint8Array(b))
                .map(function (x) { return ('0' + x.toString(16)).slice(-2); })
                .join('') : null;
            } catch (e) { return null; }
          });
        } catch (e) { ev.inErr = '' + e; }
        ['r2', 'r3'].forEach(function (k) {
          try { ev[k + 'c'] = '0x' + a[+k.slice(1)].readU32().toString(16); }
          catch (e) {}
        });
        send(ev);
      }
    });
    send({ ev: 'interptap', msg: 'installed' });
  } catch (e) { send({ ev: 'interptap', msg: 'failed: ' + e }); }

  send({ ev: 'vmtap', msg: 'installed ' + VMOPS.length });
  setInterval(function () {
    try {
      var kin = Object.keys(vmtIn), kout = Object.keys(vmtOut);
      if (!kin.length && !kout.length) return;
      send({ ev: 'vmtap', in: vmtIn, out: vmtOut });
      vmtIn = {}; vmtOut = {};
    } catch (e) {}
  }, 8000);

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
