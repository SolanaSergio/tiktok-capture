#!/bin/bash
# provision_device.sh — boot redroid, install app, start frida-server.
# adb/adbd is flaky during the translated boot, so ALL device commands go
# through `docker exec` (runs as root inside the container, no adb needed).
# Frida is reached via its own port mapping (-p 27042).
# Native-bridge props passed as docker args — redroid maps ro.* args to
# properties (build.prop edits lose to cmdline args anyway).
set -euo pipefail
cd "$(dirname "$0")"
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO=sudo
TRANSLATOR=${TRANSLATOR:-libndk}
if [ "$TRANSLATOR" = none ]; then
  # arm64 host — native execution, no bridge
  NDK_IMG=redroid/redroid:11.0.0-latest
  FRIDA_ARCHS="arm arm64"
  ABI_ARGS=(
    ro.product.cpu.abilist=arm64-v8a,armeabi-v7a,armeabi
    ro.product.cpu.abilist64=arm64-v8a
    ro.product.cpu.abilist32=armeabi-v7a,armeabi
    ro.dalvik.vm.isa.arm=arm
    ro.dalvik.vm.isa.arm64=arm64
  )
else
  NDK_IMG=redroid-$TRANSLATOR:11.0.0
  [ "$TRANSLATOR" = houdini ] && NB=libhoudini.so || NB=libndk_translation.so
  FRIDA_ARCHS="x86 x86_64"
  ABI_ARGS=(
    ro.product.cpu.abilist=x86_64,arm64-v8a,x86,armeabi-v7a,armeabi
    ro.product.cpu.abilist64=x86_64,arm64-v8a
    ro.product.cpu.abilist32=x86,armeabi-v7a,armeabi
    ro.dalvik.vm.isa.arm=x86
    ro.dalvik.vm.isa.arm64=x86_64
    ro.enable.native.bridge.exec=1
    ro.enable.native.bridge.exec64=1
    ro.vendor.enable.native.bridge.exec=1
    ro.vendor.enable.native.bridge.exec64=1
    ro.dalvik.vm.native.bridge=$NB
  )
fi
CONTAINER=redroid
# 17.x frida-server crashes on redroid (helper start_vm assert); 16.5.6
# attaches fine everywhere — keep it, solve Java timing in the agent.
FRIDA_VER=${FRIDA_VER:-16.5.6}
# /data MUST live on a real local filesystem (tmpfs/ext4). The teamspace
# 'lightning' network fs breaks SQLite (SQLITE_CANTOPEN) and installd dir
# creation -> system_server crash-loops and boot never completes.
DATA=${DATA:-/tmp/redroid-data}
PKG=com.ss.android.ugc.tiktok.pro
BINDER_ARGS=()
if [ -e /dev/binderfs/binder ]; then
  BINDER_ARGS+=(--device /dev/binderfs/binder:/dev/binder
                --device /dev/binderfs/hwbinder:/dev/hwbinder
                --device /dev/binderfs/vndbinder:/dev/vndbinder)
elif [ -e /dev/binder ]; then
  BINDER_ARGS+=(--device /dev/binder:/dev/binder)
  [ -e /dev/hwbinder ] && BINDER_ARGS+=(--device /dev/hwbinder:/dev/hwbinder)
  [ -e /dev/vndbinder ] && BINDER_ARGS+=(--device /dev/vndbinder:/dev/vndbinder)
fi

dc() {  # docker-exec into the android container; whole cmdline runs under sh
  timeout "${DC_TIMEOUT:-60}" docker exec -e PATH=/system/bin:/system/xbin \
    "$CONTAINER" sh -c "$*" || true
}

echo "== [5/7] start redroid =="
docker rm -f "$CONTAINER" 2>/dev/null || true
rm -rf "$DATA" 2>/dev/null || $SUDO rm -rf "$DATA"; mkdir -p "$DATA"   # fresh boot — stale /data kept the failed state
docker run -d --name "$CONTAINER" --privileged \
  "${BINDER_ARGS[@]}" \
  -v "$DATA":/data -p 5555:5555 -p 27042:27042 -p 27043:27043 \
  "$NDK_IMG" \
  "${ABI_ARGS[@]}" \
  androidboot.redroid_width=720 \
  androidboot.redroid_height=1280 \
  androidboot.redroid_dpi=320 \
  androidboot.redroid_gpu_mode=guest

echo "   waiting for boot (docker exec getprop)..."
for i in $(seq 1 80); do
  # binderfs mounts at /dev/binderfs with dynamic minors; /dev/binder et al
  # must be symlinks to it (static --device nodes get wrong minors -> ENXIO,
  # or land 0600 -> EACCES; both abort servicemanager/zygote).
  dc "ln -sf /dev/binderfs/binder /dev/binder; ln -sf /dev/binderfs/hwbinder /dev/hwbinder; ln -sf /dev/binderfs/vndbinder /dev/vndbinder; chmod 0666 /dev/binder /dev/hwbinder /dev/vndbinder 2>/dev/null" >/dev/null 2>&1
  dc getprop sys.boot_completed | grep -q 1 && { echo "   booted after ~$((i*8))s"; break; }
  sleep 8
done
BOOTED=$(dc getprop sys.boot_completed | tr -d '\r')
echo "   abilist: $(dc getprop ro.product.cpu.abilist | tr -d '\r')"
echo "   booted:  $BOOTED"
docker ps -a --format '{{.Names}} {{.Status}}'
if [ "$BOOTED" != "1" ]; then
  echo "== boot diagnostics =="
  echo "-- docker logs --";       docker logs "$CONTAINER" 2>&1 | tail -60
  echo "-- procs --";            dc "ps -A | grep -E 'zygote|system_server|servicemanager|netd|init' | grep -v grep"
  echo "-- sockets --";          dc "ls -l /dev/socket/ 2>/dev/null | head -20"
  echo "-- native bridge --";    dc "getprop | grep -iE 'native.bridge|ndk|abilist|zygote|isa'"
  echo "-- crash buffer --";     dc "logcat -d -b crash -t 80 | tail -60"
  echo "-- main errors --";      dc "logcat -d -t 800 | grep -iE 'zygote|abort|fatal|ndk|native.?bridge|linker|SIG|dlopen|cannot' | tail -60"
  echo "-- dmesg --";            dc "dmesg 2>/dev/null | tail -30"
  echo "======================="
fi

echo "== [6/7] install TikTok =="
if [ -d apk ]; then
  docker cp apk "$CONTAINER":/data/local/tmp/apk
  dc "ls -l /data/local/tmp/apk /data/local/tmp/apk/splits | head -10"
  PM=pm
  SID=$(dc "pm install-create" | tr -d '\r' | grep -oE '[0-9]+')
  [ -z "$SID" ] && { PM="cmd package"; SID=$(dc "cmd package install-create" | tr -d '\r' | grep -oE '[0-9]+'); }
  echo "   session: $SID (via $PM)"
  if [ -n "$SID" ]; then
    for rel in TikTok_Pro-48.1.4.apk \
               splits/config.armeabi_v7a.apk \
               splits/df_a_dex.apk \
               splits/df_location.config.armeabi_v7a.apk \
               splits/df_pns_biz.config.armeabi_v7a.apk; do
      SZ=$(dc "stat -c%s /data/local/tmp/apk/$rel" | tr -d '\r')
      [ -z "$SZ" ] && { echo "   !! missing $rel"; continue; }
      echo "   writing $rel ($SZ bytes)"
      DC_TIMEOUT=180 dc "$PM install-write -S $SZ $SID $(basename "$rel") /data/local/tmp/apk/$rel"
    done
    DC_TIMEOUT=120 dc "$PM install-commit $SID"
  fi
  dc "pm list packages | grep -i tiktok"
  echo "== abi selection =="
  dc "dumpsys package $PKG | grep -iE 'primaryCpuAbi|secondaryCpuAbi|legacyNative|cpuAbi'"
  dc "ls -la /data/app/*/lib 2>/dev/null | head -12"
else
  echo "   no ./apk dir"
fi

echo "== warm-up launch (dexopt + zoin lib download) =="
# Only libmetasec_ov.so ships in the APK — zoin downloads the rest of the
# app's .so set on first launch. The app crashes fast without libs, so
# RELAUNCH on every poll — each launch gives the downloader another window.
ZDIR=/data/user/0/$PKG/files/zoin
for i in $(seq 1 10); do
  PID=$(dc "pidof $PKG" | tr -d '\r')
  [ -z "$PID" ] && dc "monkey -p $PKG 1" >/dev/null
  sleep 20
  echo "   t+$((i*20))s pid=${PID:-dead} zoin: $(dc "find $ZDIR -name '*.so' 2>/dev/null | wc -l" | tr -d '\r') libs / $(dc "du -sm $ZDIR 2>/dev/null | cut -f1" | tr -d '\r')MB"
done

echo "== [7/7] frida =="
for ARCH in $FRIDA_ARCHS; do
  if [ ! -f /tmp/frida-server-$ARCH ]; then
    curl -fL --retry 3 --connect-timeout 20 --max-time 240 -o /tmp/fs-$ARCH.xz \
      "https://github.com/frida/frida/releases/download/${FRIDA_VER}/frida-server-${FRIDA_VER}-android-${ARCH}.xz"
    unxz -f /tmp/fs-$ARCH.xz && mv /tmp/fs-$ARCH /tmp/frida-server-$ARCH && chmod +x /tmp/frida-server-$ARCH
  fi
  docker cp /tmp/frida-server-$ARCH "$CONTAINER":/data/local/tmp/frida-server-$ARCH
done
timeout 240 python3 -m pip install -q "frida==${FRIDA_VER}" frida-tools 2>/dev/null || \
  python3 -m pip install -q --break-system-packages "frida==${FRIDA_VER}" frida-tools || true
dc "chmod 755 /data/local/tmp/frida-server-*"
# first arch on 27042 (32-bit app injection), second on 27043 (64-bit procs)
A1=$(echo $FRIDA_ARCHS | cut -d' ' -f1); A2=$(echo $FRIDA_ARCHS | cut -d' ' -f2)
dc "pkill -x frida-server-$A1; pkill -x frida-server-$A2"
dc "setsid nohup /data/local/tmp/frida-server-$A1 -l 0.0.0.0:27042 >/data/local/tmp/fs32.log 2>&1 < /dev/null &"
dc "setsid nohup /data/local/tmp/frida-server-$A2 -l 0.0.0.0:27043 >/data/local/tmp/fs64.log 2>&1 < /dev/null &"
sleep 3
dc "ps -A | grep frida"
dc "cat /data/local/tmp/fs32.log /data/local/tmp/fs64.log"

echo "== done =="
