#!/bin/bash
# provision_redroid.sh — runs ON the target machine (Ubuntu 22.04 x86_64,
# bare VM or GitHub Actions runner). Uses sudo only where needed.
# Idempotent. Expects an `apk/` dir beside this script with:
#   apk/TikTok_Pro-48.1.4.apk and apk/splits/*.apk
set -euo pipefail
cd "$(dirname "$0")"

REDROID_IMG=redroid/redroid:12.0.0_64only-latest
NDK_IMG=redroid-houdini:12.0.0
CONTAINER=redroid
FRIDA_VER=16.5.6
DATA=${PWD}/rddata
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO=sudo

echo "== [1/7] packages =="
command -v docker >/dev/null || { $SUDO apt-get update -qq && $SUDO apt-get install -y -qq docker.io; }
command -v adb    >/dev/null || { $SUDO apt-get update -qq && $SUDO apt-get install -y -qq adb; }
command -v unzip  >/dev/null || $SUDO apt-get install -y -qq unzip
command -v curl   >/dev/null || $SUDO apt-get install -y -qq curl

echo "== [2/7] binder kernel modules =="
if ! lsmod | grep -q binder_linux; then
  $SUDO apt-get install -y -qq linux-modules-extra-$(uname -r) || true
  $SUDO modprobe binder_linux devices="binder,hwbinder,vndbinder" || true
  $SUDO modprobe ashmem_linux || true
  $SUDO modprobe binfmt_misc || true
fi
$SUDO mkdir -p /dev/binderfs
$SUDO mount -t binder binder /dev/binderfs 2>/dev/null || true
ls /dev/binder* /dev/binderfs/ 2>/dev/null || echo "!! binder device missing"

echo "== [3/7] redroid image =="
timeout 600 docker pull "$REDROID_IMG" || timeout 600 $SUDO docker pull "$REDROID_IMG"

echo "== [4/7] ARM translation (libndk) =="
if ! docker image inspect "$NDK_IMG" >/dev/null 2>&1; then
  rm -rf /tmp/ndk && mkdir -p /tmp/ndk
  curl -fL --retry 3 --connect-timeout 20 --max-time 300 -o /tmp/ndk/ndk.zip \
    "https://github.com/supremegamers/vendor_intel_proprietary_houdini/archive/refs/heads/wsa-12.1.zip"
  unzip -q /tmp/ndk/ndk.zip -d /tmp/ndk/x
  SRC=$(find /tmp/ndk/x -maxdepth 2 -type d -name 'prebuilts' | head -1)
  echo "   houdini src: $SRC"

  docker create --name ndktmp "$REDROID_IMG"
  docker cp "$SRC/." ndktmp:/system/

  TMPBP=$(mktemp)
  docker cp ndktmp:/system/build.prop "$TMPBP"
  grep -q libndk_translation "$TMPBP" || cat >> "$TMPBP" <<'PROP'
ro.product.cpu.abilist=x86_64,arm64-v8a,armeabi-v7a,armeabi
ro.product.cpu.abilist32=armeabi-v7a,armeabi
ro.product.cpu.abilist64=x86_64,arm64-v8a
ro.dalvik.vm.isa.arm=x86_64
ro.dalvik.vm.isa.arm64=x86_64
ro.enable.native.bridge.exec=1
ro.enable.native.bridge.exec64=1
ro.dalvik.vm.native.bridge=libhoudini.so
ro.vendor.native.bridge.name=libhoudini.so
ro.vendor.native.bridge.name64=libhoudini.so
PROP
  docker cp "$TMPBP" ndktmp:/system/build.prop
  docker commit ndktmp "$NDK_IMG" >/dev/null
  docker rm ndktmp >/dev/null
  echo "   derived image $NDK_IMG built"
else
  echo "   $NDK_IMG already exists"
fi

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
for i in $(seq 1 40); do
  adbc shell getprop sys.boot_completed 2>/dev/null | grep -q 1 && break
  sleep 5
done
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
