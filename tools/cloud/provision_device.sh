#!/bin/bash
# provision_device.sh — boot redroid, install app, start frida-server.
set -euo pipefail
cd "$(dirname "$0")"
NDK_IMG=redroid-houdini:12.0.0
CONTAINER=redroid
FRIDA_VER=16.5.6
DATA=${PWD}/rddata

adbc() {  # adb with reconnect (bounded — fail fast when device dead)
  for _ in 1 2; do
    timeout 45 adb -s 127.0.0.1:5555 "$@" && return 0
    adb connect 127.0.0.1:5555 >/dev/null 2>&1
    timeout 20 adb -s 127.0.0.1:5555 wait-for-device 2>/dev/null || true
    sleep 3
  done
  timeout 45 adb -s 127.0.0.1:5555 "$@" || true
}

echo "== [5/7] start redroid =="
docker rm -f "$CONTAINER" 2>/dev/null || true
mkdir -p "$DATA"
docker run -d --name "$CONTAINER" --privileged \
  -v "$DATA":/data -p 5555:5555 \
  "$NDK_IMG" \
  androidboot.redroid_width=720 \
  androidboot.redroid_height=1280 \
  androidboot.redroid_dpi=320 \
  androidboot.redroid_gpu_mode=guest
sleep 15
adb connect 127.0.0.1:5555 || true
for i in $(seq 1 18); do
  timeout 15 adb -s 127.0.0.1:5555 shell getprop sys.boot_completed 2>/dev/null | grep -q 1 && break
  sleep 5
done
echo "--- container status ---"
docker ps -a --format '{{.Names}} {{.Status}}'
docker logs --tail 40 "$CONTAINER" 2>&1 | tail -40
echo "------------------------"
adbc root 2>/dev/null || true
echo "   abilist: $(adbc shell getprop ro.product.cpu.abilist 2>/dev/null | tr -d '\r')"
echo "   booted:  $(adbc shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')"

echo "== [6/7] install TikTok =="
if [ -d apk ]; then
  timeout 300 adbc install-multiple -r \
    apk/TikTok_Pro-48.1.4.apk \
    apk/splits/config.armeabi_v7a.apk \
    apk/splits/df_a_dex.apk \
    apk/splits/df_location.config.armeabi_v7a.apk \
    apk/splits/df_pns_biz.config.armeabi_v7a.apk || true
  adbc shell pm list packages | grep -i tiktok || true
else
  echo "   no ./apk dir"
fi

echo "== warm-up launch (dexopt) =="
adbc shell "monkey -p com.ss.android.ugc.tiktok.pro -c android.intent.category.LAUNCHER 1" || true
sleep 150
adbc shell "pidof com.ss.android.ugc.tiktok.pro || true"

echo "== [7/7] frida =="
if [ ! -f /tmp/frida-server ]; then
  curl -fL --retry 3 --connect-timeout 20 --max-time 240 -o /tmp/fs.xz \
    "https://github.com/frida/frida/releases/download/${FRIDA_VER}/frida-server-${FRIDA_VER}-android-x86_64.xz"
  unxz -f /tmp/fs.xz && mv /tmp/fs /tmp/frida-server && chmod +x /tmp/frida-server
fi
timeout 240 python3 -m pip install -q "frida==${FRIDA_VER}" frida-tools 2>/dev/null || \
  python3 -m pip install -q --break-system-packages "frida==${FRIDA_VER}" frida-tools || true
adbc push /tmp/frida-server /data/local/tmp/frida-server
adbc shell "chmod 755 /data/local/tmp/frida-server"
adbc shell "pkill -x frida-server;   setsid nohup /data/local/tmp/frida-server >/data/local/tmp/fs.log 2>&1 < /dev/null &"
sleep 3
adbc shell "ps -A | grep frida || cat /data/local/tmp/fs.log"
adbc forward tcp:27042 tcp:27042 || true

echo "== container tail =="
docker logs --tail 20 "$CONTAINER" 2>&1 || true
echo "== done =="
