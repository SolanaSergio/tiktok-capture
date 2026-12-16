// signup_probe.js — call the app's own account SDK send_code/check_code/
// register_verify_login inside the live process via Frida. Answers: does
// the app's own send_code (signup types) succeed on this device/network
// context, and what exact fields does it put on the wire?
'use strict';

function useAny(name) {
  try { return Java.use(name); } catch (e) {}
  var loaders = Java.enumerateClassLoadersSync();
  for (var i = 0; i < loaders.length; i++) {
    try { return Java.ClassFactory.get(loaders[i]).use(name); } catch (e) {}
  }
  throw new Error('miss ' + name);
}

function dumpMap(o) {
  try {
    var m = {}, it = o.entrySet().iterator(), c = 0;
    while (it.hasNext() && c++ < 64) {
      var e = it.next();
      m[String(e.getKey())] = String(e.getValue());
    }
    return m;
  } catch (e) { return String(o); }
}

// hook every overload of a method, tagging events
function hookAll(cls, name, tag) {
  try {
    var ms = cls[name].overloads;
    for (var i = 0; i < ms.length; i++) {
      (function (ov) {
        var types = ov.argumentTypes.map(function (t) { return t.className; });
        ov.implementation = function () {
          var args = [];
          for (var j = 0; j < arguments.length; j++) {
            var a = arguments[j];
            try {
              if (a === null) { args.push(null); continue; }
              var cn = a.getClass().getName();
              if (cn.indexOf('Map') >= 0) args.push(dumpMap(a));
              else if (cn === 'org.json.JSONObject' || cn === 'java.lang.String'
                       || cn.indexOf('Number') >= 0) args.push(String(a));
              else args.push(cn);
            } catch (e) { args.push(String(a)); }
          }
          send({ ev: tag, sig: name + '(' + types.join(',') + ')', args: args });
          return ov.apply(this, arguments);
        };
      })(ms[i]);
    }
    send({ ev: 'hooked', w: tag, n: ms.length });
  } catch (e) { send({ ev: 'hook-err', w: tag, e: String(e) }); }
}

Java.perform(function () {
  // outbound request field-map builder
  var Awm = useAny('LX.0Awm');
  hookAll(Awm, 'LIZLLL', 'awm-put');
  hookAll(Awm, 'LJ', 'awm-extras');
  hookAll(Awm, 'LJFF', 'awm-merge');
  hookAll(Awm, 'LJI', 'awm-build');

  // send_code request wrapper + response handlers
  var E0 = useAny('LX.1EH0');
  hookAll(E0, 'LJFF', 'sc-resp');
  hookAll(E0, 'LJII', 'sc-resp2');
  hookAll(E0, 'LJ', 'sc-mob');

  // check_code response handler class LX/1EHE + rvl callback LX/1EHA —
  // they are final classes; the JSON lands in the shared 0AsE parse path.
  try {
    var EGs = useAny('LX.1EGs');
    var ms = EGs.class.getDeclaredMethods();
    var names = [];
    for (var i = 0; i < ms.length; i++) names.push(ms[i].toString());
    send({ ev: 'egs-methods', list: names });
  } catch (e) { send({ ev: 'hook-err', w: '1EGs', e: String(e) }); }

  send({ ev: 'probe-ready' });
});

function fire(meth, overloadSig, args) {
  var out = {};
  Java.perform(function () {
    try {
      var EGs = useAny('LX.1EGs');
      var api = EGs.LJIIL();
      api[meth].overload.apply(api[meth], overloadSig)
        .call.apply(api[meth], [api].concat(args));
      out.fired = true;
    } catch (e) {
      out.err = String(e);
      try { out.stack = String(e.stack).slice(0, 300); } catch (e2) {}
    }
  });
  return out;
}

rpc.exports.sendcode = function (email, password, type, extrasJson) {
  var HM = null, extras = null;
  Java.perform(function () {
    HM = Java.use('java.util.LinkedHashMap');
    extras = HM.$new();
    if (extrasJson) {
      var o = JSON.parse(extrasJson);
      for (var k in o) extras.put(k, String(o[k]));
    }
  });
  return fire('LJIIJJI',
    ['java.lang.String', 'java.lang.String', 'int', 'java.util.Map', 'LX.1EIF'],
    [email, password || '', type, extras, null]);
};

rpc.exports.checkcode = function (email, code, type, extrasJson) {
  var extras = null;
  Java.perform(function () {
    extras = Java.use('java.util.LinkedHashMap').$new();
    if (extrasJson) {
      var o = JSON.parse(extrasJson);
      for (var k in o) extras.put(k, String(o[k]));
    }
  });
  return fire('LJIIIZ',
    ['java.lang.String', 'java.lang.String', 'int', 'java.util.Map', 'LX.1EHE'],
    [email, code, type, extras, null]);
};

rpc.exports.rvl = function (email, code, type, extrasJson) {
  var extras = null;
  Java.perform(function () {
    extras = Java.use('java.util.LinkedHashMap').$new();
    if (extrasJson) {
      var o = JSON.parse(extrasJson);
      for (var k in o) extras.put(k, String(o[k]));
    }
  });
  return fire('LJFF',
    ['java.lang.String', 'java.lang.String', 'int', 'java.util.Map', 'LX.1EHA'],
    [email, code, type, extras, null]);
};
