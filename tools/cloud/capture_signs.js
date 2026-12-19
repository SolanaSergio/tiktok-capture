// capture_signs.js — Frida Java hooks for TikTok Pro metasec signing.
// Architecture-independent: hooks ART-level Java methods, works under
// libndk ARM->x86 translation.
// Output: JSONL lines via send() -> capture_run.py
'use strict';

function desc(o) {
  if (o === null || o === undefined) return null;
  var t = typeof o;
  if (t === 'number' || t === 'bigint' || t === 'string' || t === 'boolean')
    return o;
  try {
    var cls = o.getClass().getName();
    // byte[] -> b64 so seed responses / sign outputs survive the trip
    if (cls === '[B') {
      var RA0 = Java.use('java.lang.reflect.Array');
      var olen = RA0.getLength(o);
      var cap = Math.min(olen, 8192);
      var js = [];
      for (var i = 0; i < cap; i++) js.push(RA0.getByte(o, i));
      var BA = Java.use('java.util.Base64');
      return { cls: cls, b64: BA.getEncoder().encodeToString(Java.array('byte', js)),
               len: olen };
    }
    // arrays (incl. byte[] / String[]) via reflection
    if (cls.charAt(0) === '[') {
      var RA = Java.use('java.lang.reflect.Array');
      var len = RA.getLength(o);
      var arr = [];
      for (var i = 0; i < len && i < 96; i++) {
        var el = RA.get(o, i);
        if (el !== null) {
          try {
            var ecn = el.getClass().getName();
            if (ecn === '[B') {
              var elen = RA.getLength(el);
              var cap2 = Math.min(elen, 8192);
              var js2 = [];
              for (var j = 0; j < cap2; j++) js2.push(RA.getByte(el, j));
              var BA2 = Java.use('java.util.Base64');
              el = 'b64:' + BA2.getEncoder().encodeToString(Java.array('byte', js2)) +
                   (elen > cap2 ? '...(' + elen + 'B)' : '');
            }
          } catch (e2) {}
        }
        arr.push(el === null ? null : String(el));
      }
      return { cls: cls, arr: arr, len: len };
    }
    // Map -> dump entries (bounded)
    if (cls.indexOf('Map') >= 0 || cls.indexOf('map') >= 0) {
      try {
        var it = o.entrySet().iterator();
        var m = {}, c = 0;
        while (it.hasNext() && c++ < 64) {
          var e = it.next();
          m[String(e.getKey())] = String(e.getValue());
        }
        return { cls: cls, map: m };
      } catch (e) {}
    }
    return { cls: cls, str: String(o).slice(0, 4096) };
  } catch (e) {
    // frida's primitive-long arg wrappers have no getClass — their toString
    // still yields the decimal value, which is all we need for handles
    try {
      var s = String(o);
      if (s && s.indexOf('[object') !== 0) return { cls: '(js)', str: s };
    } catch (e2) {}
    return { err: String(e), tag: t };
  }
}

function frameOf(a) {
  try {
    var m = Process.findModuleByAddress(a);
    if (m !== null) return m.name + '+' + a.sub(m.base).toString(16);
  } catch (e) {}
  return a.toString();
}

var JV_TRIES = 0;
var KFAC = null;
function useAny(cn) {
  if (KFAC !== null) {
    try { return KFAC.use(cn); } catch (e) {}
  }
  try { return Java.use(cn); } catch (e0) {}
  try {
    var loaders = Java.enumerateClassLoadersSync();
    for (var i = 0; i < loaders.length; i++) {
      try {
        var f = Java.ClassFactory.get(loaders[i]);
        var c = f.use(cn);
        KFAC = f;
        send({ ev: 'hook', msg: 'loaded ' + cn + ' via ' + loaders[i].toString() });
        return c;
      } catch (e) {}
    }
  } catch (e) {}
  return Java.use(cn);
}
rpc.exports.probe = function () {
  var out = {};
  Java.perform(function () {
    var cs = Java.enumerateLoadedClassesSync();
    out.count = cs.length;
    out.matches = cs.filter(function (c) {
      return /mobsec|metasec|ms\.bd|bytedance.*sec/i.test(c);
    }).slice(0, 200);
    ['ms.bd.o.k', 'com.bytedance.mobsec.metasec.ov.MS'].forEach(function (cn) {
      try { Java.use(cn); out['load_' + cn] = 'ok'; }
      catch (e) { out['load_' + cn] = String(e); }
    });
  });
  return out;
};
function whenJava(fn) {
  // arm64-native path: frida attaches before ART initialises in the
  // spawned process — Java.perform throws 'Java API not available' /
  // 'AttachCurrentThread -1'. The proc only lives ~10-20s, so retry
  // aggressively for its whole lifetime, alternating performNow.
  JV_TRIES++;
  try {
    Java.perform(fn);
  } catch (e) {
    // surface the real failure mode early — silent retries hid whether
    // this is 'Java API not available' vs 'AttachCurrentThread -1'
    if (JV_TRIES === 1 || JV_TRIES % 20 === 0)
      send({ ev: 'error', desc: 'java not ready (' + JV_TRIES + '): ' + e });
    if (JV_TRIES < 400) setTimeout(function () { whenJava(fn); }, 250);
    else send({ ev: 'error', desc: 'java never ready: ' + e });
  }
}

// ---- eager npth/pty taps (no Java needed) --------------------------------
// libnpth_dl.so is DT_NEEDED of libmetasec_ov.so: it maps as soon as the
// linker loads metasec, before any engine work. Poll for it at script load
// (spawn-attached agents land before metasec init finishes), then hook the
// package linker fns and watch the pty_* BSS slots for the hidden module.
var __npthArmed = false, __ptyArmed = false;
function __h6(b) {
  if (b === null) return null;
  var u = new Uint8Array(b), s = '';
  for (var i = 0; i < u.length; i++) s += ('0' + u[i].toString(16)).slice(-2);
  return s;
}
function __npthInstall(npthBase) {
  if (__npthArmed) return;
  __npthArmed = true;
  send({ ev: 'npth', msg: 'libnpth_dl base=' + npthBase });
  // export VAs from libnpth_dl.so .dynsym (findExportByName can't see
  // guest-ARM modules under translation)
  var NPTH_VA = { npth_dlopen: 0x1634, npth_dlsym: 0x1b1c,
                  npth_dlrel_plt_got: 0x1b24, npth_dlclose: 0x1e20,
                  npth_dlopen_force: 0x1e78, npth_dlsym_force: 0x1e80,
                  npth_dllzma_decompress: 0x2058, npth_dliterater: 0x1864 };
  Object.keys(NPTH_VA).forEach(function (nm) {
    var installed = false;
    [NPTH_VA[nm], NPTH_VA[nm] | 1].forEach(function (va) {
      if (installed) return;
      var ea = npthBase.add(va);
      try {
      Interceptor.attach(ea, {
        onEnter: function (x) {
          var ev = { ev: 'npth', fn: nm,
                     a: [x[0].toString(), x[1].toString(),
                         x[2].toString(), x[3].toString()] };
          try { ev.str = x[0].readCString(); } catch (e) {}
          try { ev.head = __h6(x[0].readByteArray(32)); } catch (e) {}
          send(ev);
        },
        onLeave: function (r) {
          send({ ev: 'npth', fn: nm + '-ret', ret: r.toString() });
        }
      });
      send({ ev: 'npth', msg: 'hooked ' + nm + ' @' + ea });
      installed = true;
      } catch (e) {}
    });
    if (!installed) send({ ev: 'npth', msg: nm + ' hook failed' });
  });
}
function __ptyInstall(mb) {
  if (__ptyArmed) return;
  __ptyArmed = true;
  send({ ev: 'pty', msg: 'watching slots @' + mb.add(0x140bf0) });
  setInterval(function () {
    try {
      var u = new Uint8Array(mb.add(0x140bf0).readByteArray(0x98));
      var vals = [], any = false;
      for (var i = 0; i < 38; i++) {
        var v = (u[i * 4] | (u[i * 4 + 1] << 8) |
                 (u[i * 4 + 2] << 16) | (u[i * 4 + 3] << 24)) >>> 0;
        vals.push(v);
        if (v !== 0) any = true;
      }
      if (!any) return;
      var slots = [], tgt = 0;
      for (var i = 0; i < vals.length; i++) {
        if (vals[i]) {
          slots.push('0x' + (0x140bf0 + i * 4).toString(16) +
                     '=0x' + vals[i].toString(16));
          if (!tgt) tgt = vals[i];
        }
      }
      send({ ev: 'pty', msg: 'slots filled', slots: slots });
      var rss = Process.enumerateRanges('---');
      var hits = [];
      for (var i = 0; i < rss.length; i++) {
        var r = rss[i], rb = r.base.toUInt32();
        for (var j = 0; j < vals.length; j++) {
          if (vals[j] && vals[j] >= rb && vals[j] < rb + r.size) {
            hits.push({ base: rb, size: r.size, prot: r.protection,
                        file: r.file ? String(r.file.path) : null });
            break;
          }
        }
      }
      send({ ev: 'pty', msg: 'regions', hits: hits });
      hits.forEach(function (h) {
        if (h.file && /metasec|npth|lib\/arm/.test(h.file)) return;
        var cap = Math.min(h.size, 0x300000);
        for (var c = 0; c < cap; c += 0x8000) {
          var n = Math.min(0x8000, cap - c);
          var aa = '0x' + (h.base + c).toString(16);
          try {
            send({ ev: 'npkg', base: aa,
                   data: __h6(ptr(aa).readByteArray(n)) });
          } catch (e) {
            send({ ev: 'npkg', base: aa, data: '' });
          }
        }
      });
    } catch (e) {}
  }, 1500);
}
function __findLibRange(sub) {
  // Module.findBaseAddress can't see guest-ARM libs under libndk
  // translation — scan mapped ranges for the file-backed base instead.
  try {
    var rs = Process.enumerateRanges('r--');
    for (var i = 0; i < rs.length; i++) {
      var r = rs[i];
      if (r.file && r.file.path && r.file.path.indexOf(sub) >= 0 &&
          r.base.and(0xfff).isNull())
        return r.base;
    }
  } catch (e) {}
  return null;
}
var __npthPoll = setInterval(function () {
  try {
    if (!__npthArmed) {
      var nb = __findLibRange('libnpth_dl.so');
      if (nb !== null) __npthInstall(nb);
    }
    if (!__ptyArmed) {
      var mb = __findLibRange('libmetasec_ov.so');
      if (mb !== null) __ptyInstall(mb);
    }
    if (!__xxteaArmed) {
      var xb = __findLibRange('libmetasec_ov.so');
      if (xb !== null) __xxteaInstall(xb);
    }
    if (__npthArmed && __ptyArmed && __xxteaArmed) clearInterval(__npthPoll);
  } catch (e) {}
}, 400);

// eager xxtea taps: xxen@0xddfb8 / xxdc@0xde104 — key ptr r2 (16B),
// buf r0, flag r1. Arms at module-map, no ctx handle needed.
var __xxteaArmed = false;
function __xxteaInstall(mb) {
  if (__xxteaArmed) return;
  __xxteaArmed = true;
  [0xddfb8, 0xde104].forEach(function (va) {
    try {
      Interceptor.attach(mb.add(va), {
        onEnter: function (x) {
          var key = null, inp = null, outp = null;
          try { key = hex(ptr(x[2].toString()).readByteArray(16)); } catch (e) {}
          try { inp = hex(ptr(x[0].toString()).readByteArray(48)); } catch (e) {}
          this.xo = x[3];
          send({ ev: 'cryptap', va: va, kind: 'xxtea',
                 r: [x[0].toString(), x[1].toString(), x[2].toString(),
                     x[3].toString()],
                 key: key, inp: inp });
        },
        onLeave: function (rv) {
          var out = null;
          try { out = hex(ptr(this.xo.toString()).readByteArray(48)); } catch (e) {}
          send({ ev: 'cryptap', va: va, kind: 'xxtea', out: out,
                 rv: rv.toString() });
        }
      });
    } catch (e) { send({ ev: 'cryptap', msg: 'xxtea tap fail ' + va + ' ' + e }); }
  });
  send({ ev: 'cryptap', msg: 'xxtea taps armed eagerly' });
}

// ---- RegisterNatives tap + runtime-class enumerator ----------------------
// MS.b is not in any on-disk dex and was never seen in a k.a dispatch —
// it is injected at runtime. JNIEnv->RegisterNatives captures whatever
// registers it; the loader enum finds which ClassLoader holds the real MS.
whenJava(function () {
  try {
    var envp = Java.vm.getEnv().handle;
    var slot = envp.readPointer().add(215 * Process.pointerSize);
    var rn = slot.readPointer();
    Interceptor.attach(rn, {
      onEnter: function (a) {
        try {
          var clsName = '?';
          try {
            clsName = Java.cast(a[1],
              Java.use('java.lang.Class')).getName();
          } catch (e0) {}
          var methods = a[2], n = a[3].toInt32();
          for (var i = 0; i < n; i++) {
            var rec = methods.add(i * 12);
            var nm = rec.readPointer().readCString();
            var sig = rec.add(4).readPointer().readCString();
            var fn = rec.add(8).readPointer();
            var mod = String(fn);
            try {
              var mm = Process.findModuleByAddress(fn);
              if (mm) mod = mm.name + '+' + fn.sub(mm.base);
            } catch (e2) {}
            send({ ev: 'regnat', cls: clsName, name: nm,
                   sig: sig, fn: fn.toString(), mod: mod });
          }
        } catch (e) {}
      }
    });
    send({ ev: 'regnat', msg: 'tap on ' + rn });
  } catch (e) {
    send({ ev: 'regnat', msg: 'tap failed ' + e });
  }
  // enumerate classloaders for the real ov.MS (methods > 0 = generated)
  var tries = 0;
  var iv = setInterval(function () {
    tries++;
    try {
      var loaders = Java.enumerateClassLoadersSync();
      var done = false;
      for (var j = 0; j < loaders.length; j++) {
        try {
          var cls = loaders[j].loadClass(
            'com.bytedance.mobsec.metasec.ov.MS');
          var ms = cls.getDeclaredMethods();
          if (ms.length === 0) continue;
          var out = { ev: 'clsenum',
                      loader: loaders[j].getClass().getName(),
                      methods: [] };
          for (var i = 0; i < ms.length; i++)
            out.methods.push(String(ms[i]));
          try {
            var f = loaders[j].getClass().getSuperclass()
                    .getDeclaredField('pathList');
            f.setAccessible(true);
            var plist = f.get(loaders[j]);
            var ef = plist.getClass().getDeclaredField('dexElements');
            ef.setAccessible(true);
            var elems = ef.get(plist);
            out.dexes = [];
            for (var i = 0; i < elems.length; i++) {
              var df = elems[i].getClass().getDeclaredField('dexFile');
              df.setAccessible(true);
              var dex = df.get(elems[i]);
              if (dex) out.dexes.push(String(dex));
            }
          } catch (e3) { out.dexerr = String(e3); }
          send(out);
          done = true;
        } catch (e4) {}
      }
      if (done || tries > 40) clearInterval(iv);
    } catch (e) {}
  }, 2000);
});

whenJava(function () {
  // crash-vector suppression: every app .so except libmetasec_ov.so is
  // zoin-delivered; until the download lands, lynx/krypton service threads
  // deref a null native handle and kill the process ~1.5s in. Stopping
  // Thread.start for those names keeps the metasec path alive — the
  // runnable never runs under any translator.
  try {
    var T = Java.use('java.lang.Thread');
    var BAD = /lynx-card/i;
    var doomed = {};
    T.setName.implementation = function (n) {
      var r = this.setName(n);
      if (n && BAD.test(n)) {
        doomed[this.getId()] = 1;
        try {
          if (T.currentThread().getId() === this.getId()) {
            send({ ev: 'hook', msg: 'java stopping thread ' + n });
            this.stop();
          }
        } catch (e) {}
      }
      return r;
    };
    T.start.implementation = function () {
      var n = this.getName();
      if ((n && BAD.test(n)) || doomed[this.getId()]) {
        send({ ev: 'hook', msg: 'suppressed thread ' + n });
        return;
      }
      return this.start();
    };
  } catch (e) {
    send({ ev: 'hook', msg: 'thread-suppress hook failed: ' + e });
  }

  try {
    var pexit = Module.findExportByName('libc.so', 'pthread_exit');
    var exitF = new NativeFunction(pexit, 'void', ['pointer']);
    function killNamedThread(n) {
      if (n && /lynx-card/i.test(n)) {
        send({ ev: 'hook', msg: 'native suppressed thread ' + n });
        exitF(ptr(0));
      }
    }
    ['pthread_setname_np', 'pthread_setname'].forEach(function (nm) {
      var a = Module.findExportByName('libc.so', nm);
      if (a === null) return;
      Interceptor.attach(a, { onEnter: function (x) {
        try { killNamedThread(x[1].readCString()); } catch (e) {}
      }});
    });
    var prctlA = Module.findExportByName('libc.so', 'prctl');
    if (prctlA !== null) {
      Interceptor.attach(prctlA, { onEnter: function (x) {
        try {
          if (x[0].toInt32() === 15) killNamedThread(x[1].readCString());
        } catch (e) {}
      }});
    }
  } catch (e) {
    send({ ev: 'hook', msg: 'native thread-exit hook failed: ' + e });
  }


  // native file-op tap: under ndk translation the guest's ARM syscalls
  // route through host x86 bionic, so libc open/openat/read/write
  // intercepts see metasec's .msf3_/sdi_v2/msdata traffic. path-filtered
  // to keep volume down; fd->path map lets us log payload heads.
  try {
    var PATH_RE = /(\.ms|msf|sdi|msdata|metasec|secdevice)/i;
    var fMap = {};          // fd -> path (interesting files only)
    var fLogged = 0;
    function _hx(b) {       // local hexifier (top-level hex() lives in tryHook)
      if (b === null) return null;
      var u = new Uint8Array(b), s = '';
      for (var i = 0; i < u.length; i++) s += ('0' + u[i].toString(16)).slice(-2);
      return s;
    }
    function rdPath(p) {
      try { return p.readCString(); } catch (e) { return null; }
    }
    function pathOk(s) { return s !== null && PATH_RE.test(s); }
    ['openat', '__openat', 'open', '__open'].forEach(function (nm) {
      var a = Module.findExportByName('libc.so', nm);
      if (a === null) return;
      var pathArg = (nm.indexOf('openat') >= 0) ? 1 : 0;
      Interceptor.attach(a, {
        onEnter: function (x) {
          var s = rdPath(x[pathArg]);
          this.p = pathOk(s) ? s : null;
        },
        onLeave: function (r) {
          var fd = r.toInt32();
          if (fd < 0) return;
          // every successful open claims the fd — evicts stale mappings
          // (fd reuse without visible close was misattributing payloads)
          if (this.p !== null) {
            fMap[fd] = this.p;
            var ev = { ev: 'fio', op: 'open', path: this.p, fd: fd };
            if (/\.ms[pf]/.test(this.p)) {
              try {
                ev.bt = Thread.backtrace(this.context, Backtracer.ACCURATE)
                  .map(function (a) { return frameOf(a); }).slice(0, 10);
              } catch (e) {}
            }
            send(ev);
          } else if (fMap[fd] !== undefined) {
            delete fMap[fd];
          }
        }
      });
    });
    // read/write + positioned variants (metasec's KV store uses pread/
    // pwrite; earlier "read" hits were fd-reuse noise from other libs)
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
            try { this.h = _hx(x[1].readByteArray(Math.min(n, 96))); } catch (e) {}
          }
        },
        onLeave: function (r) {
          if (this.f === undefined) return;
          fLogged++;
          var h = this.h;
          if (h === undefined && r.toInt32() > 0) {
            try { h = _hx(this.b.readByteArray(Math.min(r.toInt32(), 96))); } catch (e) {}
          }
          send({ ev: 'fio', op: nm, path: fMap[this.f], fd: this.f,
                 n: this.n, ret: r.toInt32(), head: h });
        }
      });
    });
    // fd recycling would misattribute payloads — drop fMap on close and
    // on every non-file fd producer (socket/pipe/dup claim recycled fds)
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
    ['pipe', 'pipe2'].forEach(function (nm) {
      var a = Module.findExportByName('libc.so', nm);
      if (a === null) return;
      Interceptor.attach(a, {
        onLeave: function (r) {
          if (r.toInt32() !== 0) return;
          try {
            var f0 = this.a[0].readU32(), f1 = this.a[0].add(4).readU32();
            if (fMap[f0] !== undefined) delete fMap[f0];
            if (fMap[f1] !== undefined) delete fMap[f1];
          } catch (e) {}
        },
        onEnter: function (x) { this.a = x; }
      });
    });
    // stdio + mmap taps — metasec reads .msp via fopen/fread or mmap,
    // neither of which hits the read()/pread() export hooks
    var fpMap = {};   // FILE* -> path
    try {
      var fop = Module.findExportByName('libc.so', 'fopen');
      if (fop !== null) {
        Interceptor.attach(fop, {
          onEnter: function (x) { this.p = rdPath(x[0]); },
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
            this.f = fpMap[fp] !== undefined ? { fp: fp, buf: x[0], n: nm === 'fread' ? x[1].toInt32() * x[2].toInt32() : 0 } : undefined;
          },
          onLeave: function (r) {
            if (this.f === undefined) return;
            var h = null;
            try { h = _hx(this.f.buf.readByteArray(Math.min(this.f.n || 64, 96))); } catch (e) {}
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
                   head: _hx(r.readByteArray(Math.min(this.l, 96))) });
          }
        });
      }
    } catch (e) {}
    send({ ev: 'hook', msg: 'fio tap installed' });
    // lynx/zoin null-deref guard: translated callers jump straight into the
    // memmove byte-copy tail (memmove_generic+0x263) with a bogus src in eax
    // (observed eax=1). Redirect only bad sources to edx (dest) so normal
    // callers keep exact semantics.
    try {
      var lc = Module.findBaseAddress('libc.so') || Process.getModuleByName('libc.so').base;
      var tail = lc.add(0x56bd3);
      // catch the lynx-card null-deref: bad src in eax -> read dest instead
      Process.setExceptionHandler(function (d) {
        try {
          var pc = d.context.pc || d.context.eip; if (pc && pc.equals(tail)) {
            var a = d.context.eax.toUInt32();
            if (a < 0x10000) {
              d.context.eax = d.context.edx;
              send({ ev: 'hook', msg: 'lynxtail rescued eax=' + a });
              return true;
            }
          }
        } catch (e) {}
        return false;
      });
      send({ ev: 'hook', msg: 'lynxtail handler installed @' + tail });
      // proactive interpose: npth's own SEGV handler can win the race over
      // the exception handler, so sanitize the bad src at call time instead.
      try {
        var mv = lc.add(0x56a90); // memmove_generic entry-ish; verify below
        var mm = Module.findExportByName('libc.so', 'memmove') ||
                 Module.findExportByName('libc.so', '__memmove_chk') || mv;
        Interceptor.attach(mm, {
          onEnter: function (a) {
            try {
              var s = a[1].toUInt32();
              if (s < 0x10000) {
                this.fixed = true;
                a[1] = a[0];
                send({ ev: 'hook', msg: 'memmove sanitize src=' + s });
              }
            } catch (e) {}
          }
        });
        send({ ev: 'hook', msg: 'memmove sanitize on @' + mm });
      } catch (e) {
        send({ ev: 'hook', msg: 'memmove sanitize fail ' + e });
      }
    } catch (e) {
      send({ ev: 'hook', msg: 'lynxtail fail ' + e });
    }
    // exec-fault rescue: guest ARM code jumps into heap/anon pages that
    // lack +x under ndk translation (SEGV_ACCERR on tp-io-* threads).
    // Flip the faulting page to rwx and continue — the engine legitimately
    // materializes code in heap (blx trampolines).
    try {
      var prevH = Process.setExceptionHandler(function (d) {
        try {
          var fa = d.address || (d.memory ? d.memory.address : null);
          var pc = d.context.pc || d.context.eip;
          // SEGV_ACCERR on fetch: pc itself is the faulting addr on x86
          var tgt = fa || pc;
          if (!tgt) return false;
          var page = tgt.and(0xfffff000);
          var inRange = false;
          try { inRange = !!Process.findRangeByAddress(tgt); } catch (e0) {}
          if (!inRange) {
            if (!window.__xfN) window.__xfN = 0;
            if (++window.__xfN < 20) {
              send({ ev: 'hook', msg: 'xfault unmapped pc=' + pc + ' fa=' + fa +
                    ' type=' + d.type + ' op=' + (d.memory ? d.memory.operation : '?') });
            }
            return false;
          }
          Memory.protect(page, 0x1000, 'rwx');
          send({ ev: 'hook', msg: 'execflip rescued pc=' + pc +
                ' fa=' + fa + ' page=' + page });
          return true;
        } catch (e) {}
        try { if (typeof prevH === 'function') return prevH(d); } catch (e2) {}
        return false;
      });
      send({ ev: 'hook', msg: 'execflip handler installed' });
    } catch (e) {
      send({ ev: 'hook', msg: 'execflip fail ' + e });
    }
  } catch (e) {
    send({ ev: 'hook', msg: 'fio tap failed: ' + e });
  }

  // metasec classes load during splash — poll until available instead of
  // dying on a too-early attach
  function tryHook(tries) {
    try {
      useAny('ms.bd.o.k');
    } catch (e) {
      if (tries > 0) {
        send({ ev: 'hook', msg: 'ms.bd.o.k not loaded yet, retry ' + tries });
        setTimeout(function () { tryHook(tries - 1); }, 3000);
      } else {
        send({ ev: 'hook', msg: 'ms.bd.o.k NEVER loaded: ' + e });
      }
      return;
    }
    doHook();
  }
  tryHook(40);
});

function doHook() {
  Java.perform(function () {
  var k = useAny('ms.bd.o.k');
  var ovs = k.a.overloads;
  send({ ev: 'hook', msg: 'k.a overloads=' + ovs.length });
  ovs.forEach(function (ov, idx) {
    ov.implementation = function () {
      var args = [];
      for (var i = 0; i < arguments.length; i++) {
        var a = arguments[i];
        args.push((a !== null && typeof a === 'object') ? desc(a) : a);
      }
      var t0 = Date.now();
      var ret = ov.apply(this, arguments);
      // capture handle VALUES as decimal strings — frida GCs borrowed
      // jobjects ("Wrapper is disposed"), strings are immortal and
      // JLong.valueOf() rebuilds the real Long at call time
      if (arguments.length > 2 && arguments[2] !== null) {
        try {
          if (ctxHandle === null) ctxHandle = String(arguments[2]);
          if (arguments[0] === 50331649) signHandle = String(arguments[2]);
        } catch (e) {}
      }
      if (arguments[0] === 67108866 && ret !== null) {
        try { mintedHandle = String(ret); } catch (e) {}
      }
      send({
        ev: 'ka', ts: t0,
        sig: ov.argumentTypes.map(function (t) { return t.className; }).join(','),
        args: args, ret: desc(ret)
      });
      return ret;
    };
  });

  // also hook MS.b if the generated class is visible
  try {
    var MS = useAny('com.bytedance.mobsec.metasec.ov.MS');
    // SDI_INJECT: return a synthetic sec_device_id for the `*-sdi` keva get
    // (0x1000022). The real get returns null on emulator because zti/dsign
    // attestation fails; injecting proves whether the native sign path then
    // populates Argus field16 and reveals the expected value format.
    var SDI_INJECT = '__SDI_INJECT__';
    if (SDI_INJECT.indexOf('__SDI_INJECT__') !== -1) SDI_INJECT = null;
    MS.b.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var args = [];
        for (var i = 0; i < arguments.length; i++) {
          var a = arguments[i];
          args.push((a !== null && typeof a === 'object') ? desc(a) : a);
        }
        var ret = ov.apply(this, arguments);
        var ev = { ev: 'msb', ts: Date.now(), args: args, ret: desc(ret) };
        if (SDI_INJECT && arguments[0] === 16777250) {
          var tag = (arguments[4] !== null && typeof arguments[4] === 'object')
            ? String(arguments[4]) : String(arguments[4]);
          if (/-sdi$/.test(tag)) {
            ev.sdi_inject = SDI_INJECT;
            ret = SDI_INJECT;
            ev.ret = desc(ret);
          }
        }
        if (arguments[0] === 0x10003 || arguments[0] === 65539) {
          try {
            ev.bt = Thread.backtrace(this.context, Backtracer.FUZZY)
              .map(function (a) { return frameOf(a); }).slice(0, 12);
          } catch (e) {}
        }
        if (arguments[0] === 196609) {
          try {
            ev.jbt = Java.use('java.lang.Throwable').$new()
              .getStackTrace().toString().slice(0, 1200);
          } catch (e) { ev.jbt = 'err ' + e; }
          try {
            ev.bt = Thread.backtrace(this.context, Backtracer.FUZZY)
              .map(function (a) { return frameOf(a); }).slice(0, 12);
          } catch (e) {}
        }
        send(ev);
        return ret;
      };
    });
    send({ ev: 'hook', msg: 'MS.b hooked' });
  } catch (e) {
    send({ ev: 'hook', msg: 'MS.b not loadable: ' + e });
  }

  // ---- TicketGuard/zti trace: find where the sdi/dsign flow fails ----
  try {
    var TG = useAny('com.bytedance.android.sdk.ticketguard.TicketGuardService');
    ['getConsumerRequestContent', 'getProviderContent', 'handleConsumerResponse',
     'handleProviderResponse', 'reeSign', 'getBase64ReePub', 'peekBase64ReePub',
     'tryInit', 'getInitResult'].forEach(function (mn) {
      try {
        TG[mn].overloads.forEach(function (ov) {
          ov.implementation = function () {
            var t0 = Date.now(), res = null, err = null;
            try { res = ov.apply(this, arguments); }
            catch (e) { err = String(e); }
            var out = { ev: 'tg', ts: t0, m: mn, res: desc(res), err: err };
            try {
              if (res !== null && typeof res === 'object') {
                ['requestContent', 'requestSign', 'tsSign', 'ticket',
                 'type'].forEach(function (f) {
                  try { var v = res[f].value; if (v) out[f] = String(v).slice(0, 120); } catch (e0) {}
                });
              }
            } catch (e2) {}
            send(out);
            if (err) throw err;
            return res;
          };
        });
      } catch (e1) {}
    });
    send({ ev: 'hook', msg: 'ticketguard hooked' });
  } catch (e) {
    send({ ev: 'hook', msg: 'ticketguard hook fail: ' + e });
  }
  try {
    var BD = useAny('com.bytedance.bdinstall.BDDeviceTokenInterceptor');
    BD.intercept.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var t0 = Date.now(), res = null, err = null;
        try { res = ov.apply(this, arguments); }
        catch (e) { err = String(e); }
        send({ ev: 'tg', ts: t0, m: 'BD.intercept', res: desc(res), err: err });
        if (err) throw err;
        return res;
      };
    });
    send({ ev: 'hook', msg: 'bdinterceptor hooked' });
  } catch (e) {
    send({ ev: 'hook', msg: 'bdinterceptor hook fail: ' + e });
  }

  // direct probe of the TicketGuard service — answers whether the REE key /
  // reeSign path is functional on this device without waiting for the
  // natural dsign attempt (which never fires if REE init already failed)
  rpc.exports.tgprobe = function () {
    var out = {};
    Java.perform(function () {
      try {
        var FW = useAny('com.bytedance.android.sdk.ticketguard.TicketGuardFramework');
        var svc = FW.INSTANCE.value.getService();
        out.svc = svc === null ? 'null' : 'ok';
        if (svc !== null) {
          try { out.init = String(svc.getInitResult('dsign')); } catch (e) { out.init = 'ERR ' + e; }
          try { out.reepub = svc.getBase64ReePub(); } catch (e) { out.reepub = 'ERR ' + e; }
          try { out.reesign = svc.reeSign('AAAAAAAAAAAAAAAAAAAAAA==', 'dGVzdA=='); } catch (e) { out.reesign = 'ERR ' + e; }
        }
      } catch (e) { out.err = String(e); }
    });
    return out;
  };
  // second stage — content builders (can block on network; called separately
  // so the fast probe always lands inside the ~10s spawn window)
  rpc.exports.tgcontent = function () {
    var out = {};
    Java.perform(function () {
      try {
        var FW = useAny('com.bytedance.android.sdk.ticketguard.TicketGuardFramework');
        var svc = FW.INSTANCE.value.getService();
        if (svc === null) { out.err = 'no svc'; return; }
        try {
          var PRP = useAny('com.bytedance.android.sdk.ticketguard.ProviderRequestParam');
          var p = PRP.$new('/service/2/dsign/', 'dGVzdA==');
          var pc = svc.getProviderContent(p);
          out.provider = desc(pc);
          if (pc !== null) {
            try {
              var fs = pc.getClass().getDeclaredFields();
              out.pfields = [];
              for (var fi = 0; fi < fs.length; fi++) {
                fs[fi].setAccessible(true);
                var v = fs[fi].get(pc);
                out.pfields.push(fs[fi].getName() + '=' + desc(v));
              }
            } catch (e3) { out.pfields = 'ERR ' + e3; }
          }
        } catch (e) { out.provider = 'ERR ' + e; }
        try {
          var CAM = useAny('X.0BAM');
          var c = CAM.$new('a', 'b', 'c', false, false);
          out.consumer = desc(svc.getConsumerRequestContent(c));
        } catch (e) { out.consumer = 'ERR ' + e; }
      } catch (e) { out.err = String(e); }
    });
    return out;
  };

  // ---- signing oracle: replay live handle + call k.a(0x3000001) on demand ----
  // natural traffic: a(0x4000002, 0, ctxHandle, '473824', null) -> Long signHandle
  //                  a(0x3000001, 0, signHandle, url, String[] hdrs) -> String[]
  var ctxHandle = null, signHandle = null, mintedHandle = null;
  var inSignWindow = false;
  var gbase = null;
  // dumpprog: read the VM sign program directly. Guest VA space == host
  // address space under libndk, so no code hook is needed. desc_a lives at
  // module offset 0xeff90 -> field0 = program VA (live example 0xdbb7568 =
  // device base + 0xff568). Dump the resolved program + module-adjacent
  // rw- ranges so the whole program heap ships regardless of drift.
  var progDone = false, segDumped = false, pdTries = 0, elfLogged = false,
      pdSent = {};
  function findBase() {
    if (gbase !== null) return gbase;
    try {
      gbase = Module.findBaseAddress('libmetasec_ov.so');
      if (gbase !== null) return gbase;
    } catch (e) {}
    // libndk maps the guest lib into anonymous memory with host-side
    // permissions: scan every readable range's start for an ARM ET_DYN ELF
    // whose first page names 'metasec'
    var rs = [];
    ['r--', 'r-x', 'rw-', 'rwx', '--x', '-w-'].forEach(function (p) {
      try { rs = rs.concat(Process.enumerateRanges(p)); } catch (e) {}
    });
    // fast path first: file-backed 'metasec' range needs no memory reads —
    // the full ELF scan below can outlive the crash window
    for (var i = 0; i < rs.length; i++) {
      var r = rs[i];
      if (r.file && r.file.path && r.file.path.indexOf('metasec') >= 0 &&
          r.base.and(0xfff).isNull()) {
        try {
          var h = new Uint8Array(r.base.readByteArray(0x40));
          if (h[0] === 0x7f && h[1] === 0x45 && h[2] === 0x4c &&
              h[3] === 0x46) { gbase = r.base; return gbase; }
        } catch (e) {}
      }
    }
    var elfSeen = 0, pathHits = 0;
    for (var i = 0; i < rs.length; i++) {
      var r = rs[i];
      if (r.file && r.file.path && r.file.path.indexOf('metasec') >= 0) pathHits++;
      if (r.size < 0x1000 || !r.base.and(0xfff).isNull()) continue;
      try {
        var h = new Uint8Array(r.base.readByteArray(0x40));
        if (h[0] !== 0x7f || h[1] !== 0x45 || h[2] !== 0x4c || h[3] !== 0x46) continue;
        elfSeen++;
        if (h[18] !== 0x28 || h[16] !== 3) continue;
        var u = new Uint8Array(r.base.readByteArray(0x8000)), found = false;
        for (var j = 0; j + 8 < u.length; j++) {
          if (u[j] === 0x6d && u[j+1] === 0x65 && u[j+2] === 0x74 &&
              u[j+3] === 0x61 && u[j+4] === 0x73 && u[j+5] === 0x65 &&
              u[j+6] === 0x63) { found = true; break; }
        }
        if (found) { gbase = r.base; break; }
      } catch (e) {}
    }
    if (!elfLogged) {
      send({ ev: 'progdump', item: { tag: 'ranges', n: rs.length,
             elfs: elfSeen, metasecPath: pathHits } });
    }
    elfLogged = true;
    return gbase;
  }
  function dumpProgNow(sink) {
    var base = findBase();
    if (base === null) return { error: 'no base' };
    var out = [];
    // desc_a array: module vaddr 0x133f90 (seg2, .data). Stored entries are
    // base-relative VAs into the runtime program arena (file@0x132f90 holds
    // 0xffb568 -> live pva = base + 0xffb568). Stream items: send each as it
    // is produced so a mid-dump crash still yields partial data.
    var rawEmit = (typeof sink === 'function')
        ? sink : function (d) { out.push(d); };
    var emit = function (d) {
      var k = d.tag + '|' + (d.idx !== undefined ? d.idx : '') + '|' +
              (d.va !== undefined ? d.va : '') + '|' + (d.err || '');
      if (d.err) k += '|' + Math.floor(pdEvents / 25);  // errors retried
      if (pdSent[k]) return;
      pdSent[k] = 1;
      rawEmit(d);
    };
    var da = base.add(0x133f90);
    for (var e = 0; e < 16; e++) {
      var pv = 0;
      try { pv = da.add(4 * e).readU32(); } catch (ex) { break; }
      emit({ tag: 'desc_a', idx: e, stored: '0x' + pv.toString(16) });
    }
    for (var e = 0; e < 16; e++) {
      var pv = 0;
      try { pv = da.add(4 * e).readU32(); } catch (ex) { break; }
      if (pv === 0) continue;
      var n = (e === 0) ? 0x10000 : 0x2000;
      try {
        var u0 = new Uint8Array(ptr(pv).readByteArray(0x400)), nz0 = 0;
        for (var i = 0; i < u0.length; i++) if (u0[i]) nz0++;
        if (nz0 === 0) { emit({ tag: 'progz', idx: e, va: '0x' + pv.toString(16) }); continue; }
        var pb = ptr(pv).readByteArray(n);
        var u = new Uint8Array(pb), hs = '', nz = 0;
        for (var i = 0; i < u.length; i++) {
          hs += ('0' + u[i].toString(16)).slice(-2);
          if (u[i]) nz++;
        }
        emit({ tag: 'prog', idx: e, va: '0x' + pv.toString(16), hex: hs });
        if (e === 0 && nz > 64) progDone = true;
      } catch (ex) { emit({ tag: 'prog', idx: e, err: String(ex) }); }
    }
    if (!segDumped) {
      segDumped = true;
      var rws = Process.enumerateRanges('rw-');
      for (var i = 0; i < rws.length; i++) {
        var r = rws[i];
        if (r.base.compare(base) < 0 || r.base.compare(base.add(0x400000)) > 0)
          continue;
        var n = Math.min(r.size, 0x40000);
        try {
          var u = new Uint8Array(r.base.readByteArray(n)), hs = '';
          for (var j = 0; j < u.length; j++) hs += ('0' + u[j].toString(16)).slice(-2);
          emit({ tag: 'seg', va: r.base.toString(), n: r.size, hex: hs });
        } catch (e) {}
      }
    }
    return { dump: out };
  }
  rpc.exports.dumpprog = function () {
    try { return dumpProgNow(); } catch (e) { return { error: String(e) }; }
  };
  // event-driven retry: timers may never fire before the lynx crash, so every
  // k.a call / metasec open re-attempts the dump until it lands
  var pdEvents = 0;
  function tryDump() {
    if (progDone || pdEvents >= 400) return;
    pdEvents++;
    try {
      dumpProgNow(function (d) {
        send({ ev: 'progdump', item: d });
      });
      if (gbase === null && pdEvents <= 3)
        send({ ev: 'progdump', item: { tag: 'res', res: { error: 'no base' } } });
    } catch (e) {
      if (pdEvents <= 3)
        send({ ev: 'progdump', item: { tag: 'err', err: String(e) } });
    }
  }
  function callKA(op, handle, url, arg5, tried) {
    // frida won't coerce JS number -> primitive long; Method.invoke unboxes
    // a boxed java.lang.Long natively, so reflection is the reliable path.
    var kk = useAny('ms.bd.o.k');
    var JInt = Java.use('java.lang.Integer');
    var JLong = Java.use('java.lang.Long');
    var m = kk.class.getDeclaredMethod('a', Java.array('java.lang.Class', [
      JInt.TYPE.value, JInt.TYPE.value, JLong.TYPE.value,
      Java.use('java.lang.String').class,
      Java.use('java.lang.Object').class]));
    m.setAccessible(true);
    var jurl = url === null ? null : Java.use('java.lang.String').$new(url);
    // captured handle is frida's internal long-boxing, not a real jobject —
    // rebuild a genuine java.lang.Long from its decimal string
    var harg;
    try { harg = JLong.valueOf(String(handle)); }
    catch (e) {
      throw new Error('handle->Long failed: ' + typeof handle + ' "'
                      + String(handle).slice(0, 60) + '"');
    }
    var args = Java.array('java.lang.Object', [
      JInt.valueOf(String(op)), JInt.valueOf('0'), harg, jurl, arg5]);
    tried.push('refl');
    return m.invoke(null, args);
  }
  rpc.exports.sign = function (url, hdrsJson) {
    var result = null, err = null;
    var tried = ['ctx=' + (ctxHandle !== null), 'sh=' + (signHandle !== null)];
    Java.perform(function () {
      try {
        var hObj = signHandle || mintedHandle;
        if (hObj === null) {
          var cands = [];
          if (ctxHandle !== null) cands.push(ctxHandle);
          if (cands.indexOf('0') < 0) cands.push('0');
          for (var ci = 0; ci < cands.length && hObj === null; ci++) {
            try {
              var mr = callKA(0x4000002, cands[ci], '473824', null, tried);
              if (mr !== null) { hObj = String(mr); mintedHandle = hObj; }
            } catch (e) { tried.push('mint' + ci + ':' + String(e).slice(0, 60)); }
          }
        }
        if (hObj === null) { err = 'no handle yet [' + tried.join('|') + ']'; return; }
        // arg5 MUST be a real array — native calls GetArrayLength(arg5)
        // unconditionally and NULL -> fatal JNI abort. Java.array() on an
        // empty array yields no real jobject ("expected a pointer" when
        // stored into Object[]) — reflect.Array.newInstance always does.
        var RA = Java.use('java.lang.reflect.Array');
        var JStr = Java.use('java.lang.String');
        var attempts = [];
        try {
          attempts.push(RA.newInstance(JStr.class, 0));
        } catch (e0) { tried.push('emptyarr:' + String(e0).slice(0, 50)); }
        try {
          var pairs = JSON.parse(hdrsJson);
          var hdrArr = RA.newInstance(JStr.class, pairs.length);
          for (var hi = 0; hi < pairs.length; hi++)
            RA.set(hdrArr, hi, JStr.$new(pairs[hi]));
          attempts.push(hdrArr);
        } catch (e2) { tried.push('hdrarr:' + String(e2).slice(0, 50)); }
        var ret = null, lastErr = null;
        inSignWindow = true;
        for (var i = 0; i < attempts.length; i++) {
          try { ret = callKA(0x3000001, hObj, url, attempts[i], tried); break; }
          catch (e) { lastErr = e; tried.push('s' + i + ':' + String(e).slice(0, 60)); }
        }
        inSignWindow = false;
        if (ret === null) throw lastErr;
        var RA = Java.use('java.lang.reflect.Array');
        var n = RA.getLength(ret), out = [];
        for (var j = 0; j < n; j++) out.push(String(RA.get(ret, j)));
        result = { headers: out };
      } catch (e) { err = String(e) + ' [' + tried.join('|') + ']'; }
    });
    if (err) return { error: err };
    return result;
  };
  // generic opcode caller — e.g. callk(0x5000001, 'sdi_v2') for SDI probes
  rpc.exports.callk = function (op, strArg, b64arg) {
    var result = null, err = null;
    Java.perform(function () {
      try {
        var hObj = signHandle || mintedHandle;
        if (hObj === null) { err = 'no handle yet'; return; }
        var RA = Java.use('java.lang.reflect.Array');
        var JStr = Java.use('java.lang.String');
        var objArg;
        if (b64arg) {
          var dec = Java.use('java.util.Base64').getDecoder().decode(b64arg);
          objArg = dec;   // real byte[] — 0x1000001 decode-string op wants it
        } else {
          objArg = RA.newInstance(JStr.class, 0);
        }
        var ret = callKA(op, hObj, strArg === '' ? null : strArg, objArg, []);
        result = ret === null ? null : String(ret);
      } catch (e) { err = String(e); }
    });
    if (err) return { error: err };
    return { ret: result };
  };
  // ---- guest-memory dump for offline emulation seeding ----
  // libndk keeps the guest ARM .so image mapped verbatim (file-backed).
  // Reading it via Memory.readByteArray is safe (no Interceptor = no
  // agent-mutex deadlock). We dump: opcode->handler registry (std::__tree
  // at base+0x13f42c), the module ctx a handle points at, the config
  // object, and the whole .data/.bss segment (globals the service reads).
  // ---- mobsec/security-facade family hooks ----
  // Hook every declared method of classes in the metasec facade family.
  // Native->Java JNI invocations (callback objects registered via
  // 0x5000001) DO surface through Java hooks; sdi getters will too.
  var famHooked = false;
  function hookFamily() {
    if (famHooked) return;
    famHooked = true;
    Java.perform(function () {
      var skip = {'ms.bd.o.k': 1, 'com.bytedance.mobsec.metasec.ov.MS': 1,
                  'java.lang.Thread': 1};
      var re = /mobsec|metasec|matrix|DmtSec|SecApi|X\.0Arm|X\.0BnU|TTNet/i;
      var classes = Java.enumerateLoadedClassesSync().filter(function (c) {
        return re.test(c) && c.indexOf('android.') !== 0 &&
               c.indexOf('java.') !== 0 && !skip[c];
      });
      send({ ev: 'fam', msg: 'matched ' + classes.length + ' classes',
             classes: classes });
      classes.forEach(function (cn) {
        var cls;
        try { cls = Java.use(cn); } catch (e) { return; }
        var ms;
        try { ms = cls.class.getDeclaredMethods(); } catch (e) { return; }
        var n = 0;
        ms.forEach(function (m) {
          if (n > 24) return;
          var name = m.getName();
          var mref;
          try { mref = cls[name]; } catch (e) { return; }
          if (!mref || !mref.overloads) return;
          var sig = cn + '.' + name;
          try {
            mref.overloads.forEach(function (ov) {
              var calls = 0;
              ov.implementation = function () {
                calls++;
                var logit = calls <= 8;
                var args = [];
                if (logit) {
                  for (var i = 0; i < arguments.length; i++) {
                    var a = arguments[i];
                    try { args.push((a !== null && typeof a === 'object') ? desc(a) : a); }
                    catch (e) { args.push('?'); }
                  }
                }
                var ret = ov.apply(this, arguments);
                if (logit) {
                  send({ ev: 'famcall', m: sig, args: args, ret: desc(ret) });
                } else if (calls === 9) {
                  send({ ev: 'famcall', m: sig, args: ['<throttled>'], ret: null });
                }
                return ret;
              };
            });
            n++;
          } catch (e) {}
        });
        send({ ev: 'fam', msg: 'hooked ' + n + ' methods on ' + cn });
      });
    });
  }
  rpc.exports.hookfamily = function () { famHooked = false; hookFamily(); };

  var dumpDone = false;
  function hex(b) {
    var u = new Uint8Array(b), s = '';
    for (var i = 0; i < u.length; i++) s += ('0' + u[i].toString(16)).slice(-2);
    return s;
  }
  function r32(p) { try { return p.readU32(); } catch (e) { return 0; } }
  function dumpGuest() {
    if (dumpDone) return;
    dumpDone = true;
    try {
      var base = null;
      var ranges = Process.enumerateRanges('r--');
      for (var i = 0; i < ranges.length; i++) {
        var r = ranges[i];
        if (r.file && r.file.path &&
            r.file.path.indexOf('metasec') >= 0 && r.base.and(0xfff).isNull()) {
          try {
            var h = new Uint8Array(r.base.readByteArray(0x14));
            if (h[0] === 0x7f && h[1] === 0x45 && h[2] === 0x4c && h[3] === 0x46) {
              base = r.base; break;
            }
          } catch (e) {}
        }
      }
      if (base === null) {
        // fallback: ARM ELF at a range start containing 'metasec' text
        for (var i = 0; i < ranges.length; i++) {
          var r = ranges[i];
          if (r.size < 0x40000 || !r.base.and(0xfff).isNull()) continue;
          try {
            var h = new Uint8Array(r.base.readByteArray(0x40));
            if (h[0] === 0x7f && h[1] === 0x45 && h[2] === 0x4c &&
                h[3] === 0x46 && h[18] === 0x28 && h[16] === 3) {
              var s = r.base.readByteArray(0x8000);
              var u = new Uint8Array(s), found = false;
              for (var j = 0; j + 8 < u.length; j++) {
                if (u[j] === 0x6d && u[j+1] === 0x65 && u[j+2] === 0x74 &&
                    u[j+3] === 0x61 && u[j+4] === 0x73 && u[j+5] === 0x65 &&
                    u[j+6] === 0x63) { found = true; break; }
              }
              if (found) { base = r.base; break; }
            }
          } catch (e) {}
        }
      }
      if (base === null) { send({ ev: 'memdump', msg: 'guest lib not found' }); return; }
      send({ ev: 'memdump', msg: 'guest base=' + base });
      gbase = base;
      // crypto tap: hook every fn the crypto descriptor points at +
      // the XTEA core — whichever path .msp decrypt rides, we catch
      // (key, input, mode, rounds) live.
      function hdr(p) { try { return hex(p.readByteArray(16)); } catch (e) { return null; } }
      var CT_VA = [0xd6a9d, 0xd6ba9, 0xd69b1, 0xdcbe7, 0x46939, 0x468b9,
                   0x5dd01, 0xc49e9, 0xdcdfb, 0xdcbdb, 0xddfb8, 0xde104];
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
                for (var i = 0; i < 4; i++) st.push(r32(sp.add(4 * i)));
              } catch (e) {}
              this.outp = x[3];
              send({ ev: 'cryptap', va: va,
                     r: [x[0].toString(), x[1].toString(), x[2].toString(),
                         x[3].toString()],
                     key: k, inp: inp, st: st.map(String) });
            },
            onLeave: function (r) {
              var out = null;
              try { out = hex(ptr(this.outp.toString()).readByteArray(16)); }
              catch (e) {}
              send({ ev: 'cryptap', va: va, out: out, rv: r.toString() });
            }
          });
        } catch (e) {}
      });
      send({ ev: 'cryptap', msg: 'tap installed on ' + CT_VA.length });
      // xg tap: the x-gorgon pins — 0x5a250 xg12 entry (in[0..5] +
      // ctx scalars), 0x5ba6c (ctx +0x10/+0x14 read site),
      // 0xae774/0xae82c ticket builder + its output string.
      function pmem(p, n) {
        try { return hex(ptr(p.toString()).readByteArray(n)); } catch (e) { return null; }
      }
      try {
        Interceptor.attach(base.add(0x5a251), {
          onEnter: function (x) {
            send({ ev: 'xgtap', site: 'xg12-entry',
                   in: [x[0].toString(), x[1].toString(), x[2].toString(),
                        x[3].toString()],
                   in1_10: pmem(ptr(x[1].toString()).add(0x10), 4),
                   in1_14: pmem(ptr(x[1].toString()).add(0x14), 4),
                   st: [r32(this.context.sp), r32(this.context.sp.add(4)),
                        r32(this.context.sp.add(8)), r32(this.context.sp.add(12)),
                        r32(this.context.sp.add(16)), r32(this.context.sp.add(20))].map(String),
                   in0m: pmem(x[0], 32), in1m: pmem(x[1], 64),
                   in2m: pmem(x[2], 32) });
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
                   r0_10: pmem(ptr(x[0].toString()).add(0x10), 4),
                   r0_14: pmem(ptr(x[0].toString()).add(0x14), 4),
                   r0m: pmem(x[0], 48) });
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
                     a0: pmem(x[0], 64), a1: pmem(x[1], 64),
                     a2: pmem(x[2], 64) });
            },
            onLeave: function (r) {
              send({ ev: 'xgtap', site: 'ticket-ret-' + va.toString(16),
                     ret: r.toString(), retm: pmem(r, 96) });
            }
          });
        } catch (e) {}
      });
      send({ ev: 'xgtap', msg: 'ticket installed' });
      // interptap: the VM interpreter entry (ARM-mode, no |1). During the
      // sign window, read desc_a (r2) -> desc_a[0] = program VA, and dump
      // the program bytecode (it lives in metasec's runtime program heap,
      // NOT in the file program store) so the cipher can be lifted offline.
      var progdumped = {};
      try {
        Interceptor.attach(base.add(0x2b7e8), {
          onEnter: function (x) {
            try {
              if (!inSignWindow) return;
              var da = x[2];
              if (da.isNull()) return;
              var pv = r32(da);
              if (!pv || progdumped[pv]) return;
              progdumped[pv] = 1;
              var u = new Uint8Array(ptr(pv.toString(16)).readByteArray(0x10000));
              var hs = '';
              for (var i = 0; i < u.length; i++)
                hs += ('0' + u[i].toString(16)).slice(-2);
              send({ ev: 'progdump', desc_a: da.toString(),
                     pva: '0x' + pv.toString(16), hex: hs });
            } catch (e) { send({ ev: 'progdump', msg: 'fail ' + e }); }
          }
        });
        send({ ev: 'xgtap', msg: 'interptap installed' });
      } catch (e) { send({ ev: 'xgtap', msg: 'interptap failed: ' + e }); }
      // PLT taps: hook the .so's own import stubs so caller lr gives the
      // exact libmetasec offset (guest bt is unusable under translation).
      // PLT stub layout: 0x13aac + reloc_index*0xc (verified by disasm).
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
      function offOf(lr) {
        try { return '+0x' + lr.sub(base).toString(16); } catch (e) { return String(lr); }
      }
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
              // aggregate non-ms-path events (flood control — see
              // capture_native.js plttap-agg)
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
                try { h = hex(this.buf.readByteArray(48)); } catch (e) {}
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
      // svc trampoline tap: ALL raw syscalls ride base+0xece40
      // (ARM: svc #0; pop {r4-r7,pc}) — caller lr identifies the stub,
      // r7 = nr, r0-r5 = args. fd->path tracked for .ms* reads.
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
            var p = this.path;
            if (fd >= 0 && this.path !== undefined && this.path !== null &&
                /\.ms[pf]|msdata|mssdk/.test(this.path)) {
              svcFd[fd] = this.path;
            }
            if (this.rbuf !== undefined) {
              var h = null;
              try { h = hex(this.rbuf.readByteArray(Math.min(this.rn, 48))); } catch (e) {}
              send({ ev: 'svctap', nm: 'read-data', at: offOf(this.context.lr),
                     head: h, n: this.rn });
            }
          }
        });
        send({ ev: 'svctap', msg: 'installed' });
      } catch (e) { send({ ev: 'svctap', msg: 'failed: ' + e }); }
      // npth taps: the hidden-package in-memory linker. npth_dlopen is
      // invoked via the rebind table (wasm import #0x137) when the
      // embedded package module loads — log args, resolved handles, and
      // every dlsym name so the hidden module's surface is enumerated.
      try {
        var npthBase = Module.findBaseAddress('libnpth_dl.so');
        if (npthBase === null) {
          var rs0 = Process.enumerateRanges('r-x');
          for (var ri = 0; ri < rs0.length; ri++) {
            try {
              var hh = new Uint8Array(rs0[ri].base.readByteArray(0x20));
              if (hh[0] === 0x7f && hh[1] === 0x45 && hh[2] === 0x4c &&
                  hh[3] === 0x46) {
                var tag = ptr(rs0[ri].base.toString())
                    .readByteArray(0x40000);
                var tu = new Uint8Array(tag), hit = false;
                for (var tj = 0; tj + 9 < tu.length; tj++) {
                  if (tu[tj] === 0x6e && tu[tj+1] === 0x70 &&
                      tu[tj+2] === 0x74 && tu[tj+3] === 0x68 &&
                      tu[tj+4] === 0x5f && tu[tj+5] === 0x64 &&
                      tu[tj+6] === 0x6c) { hit = true; break; }
                }
                if (hit) { npthBase = rs0[ri].base; break; }
              }
            } catch (e) {}
          }
        }
        send({ ev: 'npth', msg: 'libnpth_dl base=' + npthBase });
        if (npthBase !== null) {
          ['npth_dlopen', 'npth_dlopen_force', 'npth_dlsym',
           'npth_dllzma_decompress', 'npth_dlrel_plt_got',
           'npth_dlclose'].forEach(function (nm) {
            var ea = null;
            try { ea = Module.findExportByName('libnpth_dl.so', nm); } catch (e) {}
            if (ea === null) return;
            try {
              Interceptor.attach(ea, {
                onEnter: function (x) {
                  var ev = { ev: 'npth', fn: nm,
                             a: [x[0].toString(), x[1].toString(),
                                 x[2].toString(), x[3].toString()] };
                  try { ev.str = x[0].readCString(); } catch (e) {}
                  try { ev.head = hex(x[0].readByteArray(32)); } catch (e) {}
                  send(ev);
                },
                onLeave: function (r) {
                  send({ ev: 'npth', fn: nm + '-ret', ret: r.toString() });
                }
              });
            } catch (e) { send({ ev: 'npth', msg: nm + ' hook: ' + e }); }
          });
          send({ ev: 'npth', msg: 'taps installed' });
        }
      } catch (e) { send({ ev: 'npth', msg: 'failed: ' + e }); }
      // pty watcher: BSS export slots at base+0x140bf0..0x140c84 are
      // function pointers into the hidden package module — when filled,
      // report each slot and dump the r-x region they point into.
      var ptyDone = false;
      setInterval(function () {
        if (ptyDone || base === null) return;
        try {
          var u = new Uint8Array(base.add(0x140bf0).readByteArray(0x98));
          var vals = [], any = false;
          for (var i = 0; i < 38; i++) {
            var v = (u[i * 4] | (u[i * 4 + 1] << 8) |
                     (u[i * 4 + 2] << 16) | (u[i * 4 + 3] << 24)) >>> 0;
            vals.push(v);
            if (v !== 0) any = true;
          }
          if (!any) return;
          ptyDone = true;
          var slots = [];
          var tgt = 0;
          for (var i = 0; i < vals.length; i++) {
            if (vals[i]) {
              slots.push('0x' + (0x140bf0 + i * 4).toString(16) +
                         '=0x' + vals[i].toString(16));
              if (!tgt) tgt = vals[i];
            }
          }
          send({ ev: 'pty', msg: 'slots filled', slots: slots });
          if (tgt) {
            var rss = Process.enumerateRanges('---');
            var hits = [];
            for (var i = 0; i < rss.length; i++) {
              var r = rss[i], rb = r.base.toUInt32();
              for (var j = 0; j < vals.length; j++) {
                if (vals[j] && vals[j] >= rb && vals[j] < rb + r.size) {
                  hits.push({ base: rb, size: r.size, prot: r.protection,
                              file: r.file ? String(r.file.path) : null });
                  break;
                }
              }
            }
            send({ ev: 'pty', msg: 'regions', hits: hits });
            hits.forEach(function (h) {
              var cap = Math.min(h.size, 0x300000);
              for (var c = 0; c < cap; c += 0x8000) {
                var n = Math.min(0x8000, cap - c);
                var aa = '0x' + (h.base + c).toString(16);
                try {
                  send({ ev: 'npkg', base: aa,
                         data: hex(ptr(aa).readByteArray(n)) });
                } catch (e) {
                  send({ ev: 'npkg', base: aa, data: '' });
                }
              }
            });
          }
        } catch (e) {}
      }, 2000);
      // registry: std::__tree head at bias+0x13f42c. Layout differs per
      // libc++ — dump raw bytes of the head and every reachable node so
      // the layout can be decoded offline instead of assumed here.
      var mbase = base.add(0x13f42c);
      function hp32(v) { return '0x' + (v >>> 0).toString(16); }
      send({ ev: 'regmap', base: String(mbase),
             head: hex(mbase.readByteArray(0x40)) });
      var nodes = [], seen = {};
      // try both plausible roots: begin_node@0 and __end_node.__left_@4
      [r32(mbase), r32(mbase.add(4))].forEach(function (root) {
        var stack = [root];
        while (stack.length && nodes.length < 64) {
          var n = stack.pop() >>> 0;
          if (n === 0 || seen[n] || n < 0x10000) continue;
          seen[n] = 1;
          var np = ptr(hp32(n));
          var raw;
          try { raw = hex(np.readByteArray(0x20)); }
          catch (e) { continue; }
          var l = r32(np), rr = r32(np.add(4));
          nodes.push({ addr: hp32(n), raw: raw });
          if (l > 0x10000) stack.push(l);
          if (rr > 0x10000) stack.push(rr);
        }
      });
      send({ ev: 'regmap-nodes', nodes: nodes });
      // module ctx: first real handle (prefer sign, skip '0' sentinels)
      var hv = null;
      [signHandle, mintedHandle, ctxHandle].forEach(function (h) {
        if (hv === null && h !== null && String(h) !== '0') hv = h;
      });
      if (hv !== null) {
        var hvn = Number(hv);
        if (hvn < 0) hvn += 0x100000000;  // handles are guest u32 VAs
        var hp = ptr(hp32(hvn));
        send({ ev: 'ctx', handle: hv, va: hp32(hvn),
               data: hex(hp.readByteArray(0x300)) });
        // one-level pointer closure: dump 0x100B at each plausible guest ptr
        var ptrs = [];
        for (var o = 0; o < 0x300; o += 4) {
          var v = r32(hp.add(o));
          if (v > 0x08000000 && v < 0xf8000000) ptrs.push({ off: o, va: v });
        }
        var closed = [];
        for (var pi = 0; pi < ptrs.length && pi < 48; pi++) {
          try {
            closed.push({ off: ptrs[pi].off, va: hp32(ptrs[pi].va),
                          data: hex(ptr(hp32(ptrs[pi].va)).readByteArray(0x100)) });
          } catch (e) {}
        }
        send({ ev: 'ctxptrs', handle: hv, objs: closed });
      if (false) {}
        // targeted slot reads: xxtea vtable slot + engine holder chain (U8/U1)
        try {
          var probe = {};
          probe['slot_13ff68'] = hp32(r32(base.add(0x13ff68)));
          var holder = r32(base.add(0x13d700));
          probe['cell_13d700'] = hp32(holder);
          if (holder) {
            var eng = r32(ptr(hp32(holder)));
            probe['engine'] = hp32(eng);
            if (eng) {
                var vt = r32(ptr(hp32(eng)));
                probe['engine_vt'] = hp32(vt);
                if (vt) {
                  var vtp = ptr(hp32(vt));
                  var slots = {};
                  [0x18, 0x3c, 0x44, 0x5c, 0x84, 0x1c4, 0x2ac, 0x390, 0x3a0]
                    .forEach(function (s) {
                        slots['+' + s.toString(16)] = hp32(r32(vtp.add(s)));
                    });
                  probe['engine_vt_slots'] = slots;
                }
            }
          }
          send({ ev: 'slotread', probe: probe });
        } catch (e) { send({ ev: 'slotread', msg: 'failed ' + e }); }
        // config object + whole .data/.bss (seg2: pv 0x1306c0, size 0xfa7c)
        send({ ev: 'cfg', data: hex(base.add(0x1403e8).readByteArray(0x400)) });
        var seg2 = base.add(0x1306c0), SZ = 0xfa7c, CH = 0x4000;
        for (var c = 0; c < SZ; c += CH) {
          var n = Math.min(CH, SZ - c);
          send({ ev: 'seg2', off: '0x' + c.toString(16),
                   data: hex(seg2.add(c).readByteArray(n)) });
        }
        // whole-region dump: every rw- mapping containing an observed guest
        // VA (ctx, closure ptrs, registry nodes, handles). Pointer-chasing
        // misses sibling objects — page coverage catches everything.
        var wantList = [];
        function want(v) { if (v > 0x08000000) wantList.push(v); }
        want(hvn);
        ptrs.forEach(function (p) { want(p.va); });
        // second level: pointers inside the closure objects we just dumped
        closed.forEach(function (o) {
          try {
            var ob = ptr(o.va);
            for (var o2 = 0; o2 < 0x100; o2 += 4) {
              want(r32(ob.add(o2)));
            }
          } catch (e) {}
        });
        nodes.forEach(function (n) {
          [n.addr, n.left, n.right, n.parent, n.key, n.val, n.x18]
            .forEach(function (k) { want(parseInt(k)); });
        });
        [signHandle, mintedHandle, ctxHandle].forEach(function (h) {
          if (h !== null && String(h) !== '0') {
            var v = Number(h); if (v < 0) v += 0x100000000;
            want(v);
          }
        });
        // guest VAs aren't always in /proc/self/maps under redroid —
        // dump 512KB-aligned buckets covering each observed VA instead of
        // trusting enumerateRanges. ctx bucket first (most critical), and
        // unsigned math — <<19 overflows int32 for VAs >= 0x40000 pages.
        var buckets = {};
        wantList.forEach(function (v) { buckets[v >>> 19] = 1; });
        var bks = Object.keys(buckets).map(function (k) { return k | 0; });
        var ctxBk = (hvn >>> 19);
        bks.sort(function (a, b) {
          return (a === ctxBk ? -1 : b === ctxBk ? 1 : a - b);
        });
        var RC = 0x8000, budget = 0x1800000;
        bks.forEach(function (bk) {
          if (budget <= 0) return;
          var start = bk * 0x80000;
          var m = -1;
          wantList.forEach(function (v) {
            if ((v >>> 19) === bk && (m < 0 || v < m)) m = v;
          });
          if (m >= 0) start = Math.max(start, m - 0x4000);
          var cap = Math.min(0x40000, budget);
          for (var c2 = 0; c2 < cap; c2 += RC) {
            var n2 = Math.min(RC, cap - c2);
            try {
              send({ ev: 'range', base: '0x' + (start + c2).toString(16),
                     data: hex(ptr('0x' + (start + c2).toString(16))
                               .readByteArray(n2)) });
            } catch (e2) {
              send({ ev: 'range', base: '0x' + (start + c2).toString(16),
                     data: '' });
            }
          }
          budget -= cap;
        });
      hookFamily();   // last — it can wedge under libndk_translation
        send({ ev: 'memdump', msg: 'bucket dump done, ' + bks.length +
               ' buckets' });
      }
      send({ ev: 'memdump', msg: 'done' });
    } catch (e) {
      send({ ev: 'memdump', msg: 'failed: ' + e });
    }
  }

 
  // Process.enumerateThreads pollers) DEADLOCKS the spawned process — the
  // app main thread enters a gum trampoline and parks on the agent's own
  // mutex forever (debuggerd shows main inside frida-agent-32.so
  // MutexLockWithTimeout). Java-level Thread.start/setName suppression
  // above is the safe freeze — it never routes a real thread through the
  // agent.

  // pre-mint once a ctx handle exists (natural traffic supplies it) so
  // oracle calls don't burn their window on the mint round-trip
  var pm = 0;
  var pmt = setInterval(function () {
    // once a REAL handle exists (not '0' sentinel), dump guest state
    var rh = signHandle || mintedHandle;
    if (rh === null && ctxHandle !== null && String(ctxHandle) !== '0')
      rh = ctxHandle;
    if (rh !== null) {
      try { dumpGuest(); } catch (e) {}
    }
    if (mintedHandle !== null) { clearInterval(pmt); return; }
    if (ctxHandle === null) { if (++pm > 60) clearInterval(pmt); return; }
    Java.perform(function () {
      try {
        var mr = callKA(0x4000002, ctxHandle, '473824', null, []);
        if (mr !== null) {
          mintedHandle = String(mr);
          send({ ev: 'hook', msg: 'pre-minted handle ' + mintedHandle });
          clearInterval(pmt);
        }
      } catch (e) { /* keep polling */ }
    });
  }, 250);
  // decisive MS.b probe: inspect the Class object frida itself resolved —
  // getDeclaredMethods on THIS object settles whether b is declared.
  try {
    var MS = useAny('com.bytedance.mobsec.metasec.ov.MS');
    var c = MS.class;
    var rep = { ev: 'msprobe',
                cls: String(c),
                loader: String(c.getClassLoader()),
                dm: c.getDeclaredMethods().length,
                dm_pub: c.getMethods().length,
                df: c.getDeclaredFields().length,
                has_b: !!MS.b,
                b_ovl: MS.b ? MS.b.overloads.length : -1 };
    try { rep.prot = c.getProtectionDomain().toString(); } catch (e) {}
    try {
      var dl = c.getClassLoader();
      if (dl) {
        var dcs = Java.use('java.lang.Class').getMethods();
      }
    } catch (e) {}
    send(rep);
    for (var i = 0; i < rep.dm; i++)
      send({ ev: 'msprobe', m: String(c.getDeclaredMethods()[i]) });
  } catch (e) {
    send({ ev: 'msprobe', err: String(e) });
  }
  // X.08gc existence check — n forwards named entries here; if it resolves
  // with LJIIIZV, the class is generated at runtime.
  ['X.08gc', 'ms.bd.o.n', 'ms.bd.o.b'].forEach(function (cn) {
    try {
      var k = useAny(cn);
      var dm = k.class.getDeclaredMethods().length;
      var out = { ev: 'gcprobe', cls: cn, dm: dm,
                  loader: String(k.class.getClassLoader()) };
      send(out);
      for (var i = 0; i < dm; i++)
        send({ ev: 'gcprobe', cls: cn,
               m: String(k.class.getDeclaredMethods()[i]) });
    } catch (e) {
      send({ ev: 'gcprobe', cls: cn, err: String(e) });
    }
  });
  send({ ev: 'hook', msg: 'oracle ready' });
  });
}
