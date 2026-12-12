#!/bin/bash
# provision_redroid.sh — image phase: pull redroid 11 + bake libndk translation.
# Runs ON the target machine (Ubuntu x86_64, bare VM or GitHub runner).
# Proven recipe per ayasa520/redroid-script: redroid:11.0.0 (NOT _64only —
# armeabi-v7a needs the 32-bit zygote) + libndk at commit 9324a891.
set -euo pipefail
cd "$(dirname "$0")"

REDROID_IMG=redroid/redroid:11.0.0-latest
NDK_IMG=redroid-ndk:11.0.0
NDK_COMMIT=9324a8914b649b885dad6f2bfd14a67e5d1520bf
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO=sudo

echo "== [1/7] packages =="
command -v docker >/dev/null || { $SUDO apt-get update -qq && $SUDO apt-get install -y -qq docker.io; }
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

echo "== [4/7] ARM translation (libndk @ $NDK_COMMIT) =="
if ! docker image inspect "$NDK_IMG" >/dev/null 2>&1; then
  rm -rf /tmp/ndk && mkdir -p /tmp/ndk
  curl -fL --retry 3 --connect-timeout 20 --max-time 300 -o /tmp/ndk/ndk.zip \
    "https://github.com/supremegamers/vendor_google_proprietary_ndk_translation-prebuilt/archive/${NDK_COMMIT}.zip"
  unzip -q /tmp/ndk/ndk.zip -d /tmp/ndk/x
  SRC=$(find /tmp/ndk/x -maxdepth 2 -type d -name 'prebuilts' | head -1)
  echo "   libndk src: $SRC"
  chmod -R +x "$SRC"

  # patch DoBadTrampoline -> return 0 (was: log_assert+int3 abort).
  # ARM code calling an unproxied JNI fn (ubidi_openSized_66 / ICU) was
  # killing the app ~40s in. Pinned commit => fixed file offset 0xe4550.
  python3 - "$SRC/lib/libndk_translation.so" <<'PY'
import sys
f = sys.argv[1]
d = bytearray(open(f, 'rb').read())
OFF = 0xe4550
want = bytes.fromhex('5589e5535683e4f08b4d08e800000000')
if d[OFF:OFF+len(want)] != want:
    sys.exit(f'!! DoBadTrampoline prologue mismatch at {hex(OFF)} — skip patch')
d[OFF:OFF+6] = bytes.fromhex('b800a02800c3')  # mov eax,0x28a000; ret
open(f, 'wb').write(d)
print(f'   patched DoBadTrampoline @ {hex(OFF)} -> ret dummy .bss ptr')
PY

  docker create --name ndktmp "$REDROID_IMG"
  docker cp "$SRC/." ndktmp:/system/
  docker commit ndktmp "$NDK_IMG" >/dev/null
  docker rm ndktmp >/dev/null
  echo "   derived image $NDK_IMG built"
else
  echo "   $NDK_IMG already exists"
fi
echo "== image phase done =="
