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
    // arrays (incl. byte[] / String[]) via reflection
    if (cls.charAt(0) === '[') {
      var RA = Java.use('java.lang.reflect.Array');
      var len = RA.getLength(o);
      var arr = [];
      for (var i = 0; i < len && i < 96; i++) {
        var el = RA.get(o, i);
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
    return { err: String(e), tag: t };
  }
}

Java.perform(function () {
  // crash-vector suppression: every app .so except libmetasec_ov.so is
  // zoin-delivered; until the download lands, lynx/krypton service threads
  // deref a null native handle and kill the process ~1.5s in. Stopping
  // Thread.start for those names keeps the metasec path alive — the
  // runnable never runs under any translator.
  try {
    var T = Java.use('java.lang.Thread');
    var BAD = /lynx|skity|krypton|clay|animax|ttvesdk|effect/i;
    var doomed = {};
    T.setName.implementation = function (n) {
      var r = this.setName(n);
      if (n && BAD.test(n)) doomed[this.getId()] = 1;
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

  // metasec classes load during splash — poll until available instead of
  // dying on a too-early attach
  function tryHook(tries) {
    try {
      Java.use('ms.bd.o.k');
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
  var k = Java.use('ms.bd.o.k');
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
      // cache the live sign-handle from natural traffic:
      // 0x3000001 sign call: arg2 = handle; 0x4000002 mint: ret = handle
      function norm(v) {
        if (v === null || v === undefined) return null;
        if (v.longValue) return v.longValue();
        if (typeof v === 'object') { try { return parseInt(String(v)); } catch (e) { return null; } }
        return v;
      }
      if (arguments[0] === 50331649) lastHandle = norm(arguments[2]);
      if (arguments[0] === 67108866 && ret !== null) lastHandle = norm(ret);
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
    var MS = Java.use('com.bytedance.mobsec.metasec.ov.MS');
    MS.b.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var args = [];
        for (var i = 0; i < arguments.length; i++) {
          var a = arguments[i];
          args.push((a !== null && typeof a === 'object') ? desc(a) : a);
        }
        var ret = ov.apply(this, arguments);
        send({ ev: 'msb', ts: Date.now(), args: args, ret: desc(ret) });
        return ret;
      };
    });
    send({ ev: 'hook', msg: 'MS.b hooked' });
  } catch (e) {
    send({ ev: 'hook', msg: 'MS.b not loadable: ' + e });
  }

  // ---- signing oracle: mint handle + call k.a(0x3000001) on demand ----
  var lastHandle = null;
  // java.lang.Long object -> primitive long (JS number). The captured handle
  // arrives boxed; frida won't coerce a Long into a `long` param.
  function toNum(v) {
    if (v === null || v === undefined) return null;
    if (typeof v === 'number') return v;
    // invoke()'s declared return is Object — cast to Long before unboxing
    try { var c = Java.cast(v, Java.use('java.lang.Long')).longValue(); return typeof c === 'number' ? c : toNum(c); } catch (e) {}
    try { var n = v.longValue(); return typeof n === 'number' ? n : toNum(n); } catch (e) {}
    try { var p = parseInt(String(v), 10); return isNaN(p) ? null : p; } catch (e) {}
    return null;
  }
  function callKA(op, handle, url, arg5, tried) {
    // frida won't coerce JS number -> primitive long; Method.invoke unboxes
    // a boxed java.lang.Long natively, so reflection is the reliable path.
    var kk = Java.use('ms.bd.o.k');
    var JInt = Java.use('java.lang.Integer');
    var JLong = Java.use('java.lang.Long');
    var m = kk.class.getDeclaredMethod('a', Java.array('java.lang.Class', [
      JInt.TYPE.value, JInt.TYPE.value, JLong.TYPE.value,
      Java.use('java.lang.String').class,
      Java.use('java.lang.Object').class]));
    m.setAccessible(true);
    var jurl = url === null ? null : Java.use('java.lang.String').$new(url);
    var args = Java.array('java.lang.Object', [
      JInt.valueOf(String(op)), JInt.valueOf('0'),
      JLong.valueOf(String(handle)), jurl, arg5]);
    tried.push('refl');
    return m.invoke(null, args);
  }
  rpc.exports.sign = function (url, hdrsJson) {
    var result = null, err = null, tried = ['h=' + typeof lastHandle];
    Java.perform(function () {
      try {
        var kk = Java.use('ms.bd.o.k');
        var lh = toNum(lastHandle);
        if (lh === null) {
          lastHandle = callKA(0x4000002, 0, '473824', null, tried);
          lh = toNum(lastHandle);
          tried.push('mint->' + typeof lh);
        }
        if (lh === null) { err = 'no usable handle (' + tried + ')'; return; }
        var attempts = [null];
        try {
          var hdrArr = Java.array('java.lang.String', JSON.parse(hdrsJson));
          attempts.push(Java.cast(hdrArr, Java.use('java.lang.Object')));
        } catch (e2) { tried.push('hdrcast:' + String(e2).slice(0, 50)); }
        var ret = null, lastErr = null;
        for (var i = 0; i < attempts.length; i++) {
          try { ret = callKA(0x3000001, lh, url, attempts[i], tried); break; }
          catch (e) { lastErr = e; }
        }
        if (ret === null) throw lastErr;
        var RA = Java.use('java.lang.reflect.Array');
        var n = RA.getLength(ret), out = [];
        for (var j = 0; j < n; j++) out.push(String(RA.get(ret, j)));
        result = { handle: String(lh), headers: out };
      } catch (e) { err = String(e) + ' [' + tried.join('|') + ']'; }
    });
    if (err) return { error: err };
    return result;
  };
  // freeze 'lynx-card' threads on sight — they SEGV ~2s in under libndk
  // (ICU bidi bad-trampoline path); SIGSTOP them before they render.
  var frozen = {};
  try {
    var sc = new NativeFunction(
      Module.getExportByName('libc.so', 'syscall'), 'int', ['int', 'int', 'int']);
    setInterval(function () {
      try {
        Java.perform(function () {
          Process.enumerateThreads().forEach(function (t) {
            if (frozen[t.id]) return;
            try {
              var fr = Java.use('java.io.FileReader').$new(
                '/proc/self/task/' + t.id + '/comm');
              var ch = Java.array('char', [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]);
              var n = fr.read(ch, 0, 16);
              fr.close();
              var name = '';
              for (var i = 0; i < n; i++) name += ch[i];
              if (name.indexOf('lynx-card') >= 0) {
                frozen[t.id] = 1;
                sc(238, t.id, 19);  // tkill(tid, SIGSTOP)
                send({ ev: 'hook', msg: 'froze lynx thread ' + t.id });
              }
            } catch (e) {}
          });
        });
      } catch (e) {}
    }, 120);
  } catch (e) {
    send({ ev: 'hook', msg: 'thread-freeze setup failed: ' + e });
  }

  // pre-mint a handle ~400ms in (native lib initialized by then) so
  // oracle calls don't burn their ~1.5s window on the mint
  setTimeout(function () {
    Java.perform(function () {
      try {
        var kk = Java.use('ms.bd.o.k');
        var m = kk.a(0x4000002, 0, 0, '473824', null);
        lastHandle = (m && m.longValue) ? m.longValue() : m;
        send({ ev: 'hook', msg: 'pre-minted handle ' + lastHandle });
      } catch (e) { send({ ev: 'hook', msg: 'pre-mint failed: ' + e }); }
    });
  }, 400);
  send({ ev: 'hook', msg: 'oracle ready' });
  });
}
