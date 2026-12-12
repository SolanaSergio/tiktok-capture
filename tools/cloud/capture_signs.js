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
});
