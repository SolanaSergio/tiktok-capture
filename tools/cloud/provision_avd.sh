#!/bin/bash
# provision_avd.sh — install app + frida-server on a running Android emulator.
# Runs inside android-emulator-runner's script: (emulator already booted,
# KVM-accelerated, `adb` on PATH). google_apis x86_64 images for API 30+ ship
# built-in ARM translation (houdini) — real JNI coverage, no patched
# trampolines. `adb root` works because emulator builds are userdebug.
set -euo pipefail
cd "$(dirname "$0")"
FRIDA_VER=16.5.6
PKG=com.ss.android.ugc.tiktok.pro

ad() { timeout "${AD_TIMEOUT:-60}" adb shell "$@" || true; }

echo "== [5/7] wait for emulator boot =="
for i in $(seq 1 60); do
  [ "$(ad getprop sys.boot_completed | tr -d '\r')" = "1" ] && { echo "   booted after ~$((i*5))s"; break; }
  sleep 5
done
adb root >/dev/null 2>&1 || true
adb wait-for-device
echo "   abilist:   $(ad getprop ro.product.cpu.abilist | tr -d '\r')"
echo "   abilist32: $(ad getprop ro.product.cpu.abilist32 | tr -d '\r')"
echo "   model:     $(ad getprop ro.product.model | tr -d '\r')  $(ad getprop ro.build.fingerprint | tr -d '\r')"

echo "== [6/7] install TikTok =="
APKS=(apk/TikTok_Pro-48.1.4.apk \
      apk/splits/config.armeabi_v7a.apk \
      apk/splits/df_a_dex.apk \
      apk/splits/df_location.config.armeabi_v7a.apk \
      apk/splits/df_pns_biz.config.armeabi_v7a.apk)
for f in "${APKS[@]}"; do [ -f "$f" ] || echo "   !! missing $f"; done
timeout 600 adb install-multiple -r "${APKS[@]}" || \
  timeout 600 adb install-multiple "${APKS[@]}"
ad "pm list packages | grep -i tiktok"

echo "== warm-up launch (dexopt/first-boot) =="
ad "monkey -p $PKG -c android.intent.category.LAUNCHER 1"
sleep 60
ad "pidof $PKG" || true

echo "== [7/7] frida =="
for ARCH in x86_64 x86; do
  if [ ! -f /tmp/frida-server-$ARCH ]; then
    curl -fL --retry 3 --connect-timeout 20 --max-time 240 -o /tmp/fs-$ARCH.xz \
      "https://github.com/frida/frida/releases/download/${FRIDA_VER}/frida-server-${FRIDA_VER}-android-${ARCH}.xz"
    unxz -f /tmp/fs-$ARCH.xz && mv /tmp/fs-$ARCH /tmp/frida-server-$ARCH && chmod +x /tmp/frida-server-$ARCH
  fi
  adb push /tmp/frida-server-$ARCH /data/local/tmp/frida-server-$ARCH >/dev/null
done
timeout 240 python3 -m pip install -q "frida==${FRIDA_VER}" frida-tools 2>/dev/null || \
  python3 -m pip install -q --break-system-packages "frida==${FRIDA_VER}" frida-tools || true
ad "chmod 755 /data/local/tmp/frida-server-*; pkill -x frida-server-x86; pkill -x frida-server-x86_64"
# -D daemonizes -> survives the adb shell exiting; loopback + adb forward
ad "/data/local/tmp/frida-server-x86 -D -l 127.0.0.1:27042"
ad "/data/local/tmp/frida-server-x86_64 -D -l 127.0.0.1:27043"
adb forward tcp:27042 tcp:27042
adb forward tcp:27043 tcp:27043
sleep 3
ad "ps -A | grep frida"
echo "== done =="
