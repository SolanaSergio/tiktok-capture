#!/bin/bash
# provision_redroid.sh — image phase: pull redroid 11 + bake libndk translation.
# Runs ON the target machine (Ubuntu x86_64, bare VM or GitHub runner).
# Proven recipe per ayasa520/redroid-script: redroid:11.0.0 (NOT _64only —
# armeabi-v7a needs the 32-bit zygote) + libndk at commit 9324a891.
set -euo pipefail
cd "$(dirname "$0")"

REDROID_IMG=redroid/redroid:11.0.0-latest
NDK_IMG=redroid-libndk:11.0.0
NDK_COMMIT=9324a8914b649b885dad6f2bfd14a67e5d1520bf
HOU_IMG=redroid-houdini:11.0.0
HOU_COMMIT=0c149b1e14d7bfd4b2af261afc6f2e80517dbd98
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
if [ ! -e /dev/binder ] && [ -e /dev/binderfs/binder-control ] && [ ! -e /dev/binderfs/binder ]; then
  $SUDO python3 - <<'PY' || true
import fcntl, os, struct
BINDER_CTL_ADD = (3 << 30) | (ord('b') << 8) | 1 | (264 << 16)
fd = os.open('/dev/binderfs/binder-control', os.O_RDONLY)
for name in (b'binder', b'hwbinder', b'vndbinder'):
    buf = bytearray(264)
    buf[:len(name)] = name
    try:
        fcntl.ioctl(fd, BINDER_CTL_ADD, buf, True)
    except OSError:
        pass
os.close(fd)
PY
fi
ls /dev/binder* /dev/binderfs/ 2>/dev/null || echo "!! binder device missing"

echo "== [3/7] redroid image =="
timeout 600 docker pull "$REDROID_IMG" || timeout 600 $SUDO docker pull "$REDROID_IMG"

if [ "${TRANSLATOR:-libndk}" = "none" ]; then
  # arm64 host: guest arm64/aarch32 runs natively — no translation overlay.
  echo "== TRANSLATOR=none — skipping translation overlays =="
  echo "== image phase done =="
  exit 0
fi

echo "== [4/7] ARM translation overlays =="
# Two translator images, selectable via TRANSLATOR in provision_device:
#  libndk — the ONLY translator that ever ran metasec correctly (real
#           signatures captured); needs the DoBadTrampoline patch (unproxied
#           JNI -> abort). The lynx crash was NOT its fault: every other
#           app .so is zoin-delivered, missing -> null deref.
#  houdini — Intel's GPC build; dies faster (tp-io-1 SEGVs inside
#           libhoudini itself ~0.25s in) — kept as fallback.

if ! docker image inspect "$NDK_IMG" >/dev/null 2>&1; then
  rm -rf /tmp/ndk && mkdir -p /tmp/ndk
  curl -fL --retry 3 --connect-timeout 20 --max-time 300 -o /tmp/ndk/ndk.zip \
    "https://github.com/supremegamers/vendor_google_proprietary_ndk_translation-prebuilt/archive/${NDK_COMMIT}.zip"
  unzip -q /tmp/ndk/ndk.zip -d /tmp/ndk/x
  SRC=$(find /tmp/ndk/x -maxdepth 2 -type d -name 'prebuilts' | head -1)
  echo "   libndk src: $SRC"
  chmod -R +x "$SRC"

  # patch DoBadTrampoline -> return a mapped .bss pointer (was: log_assert+
  # int3 abort). Pinned commit => fixed file offset 0xe4550.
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

if ! docker image inspect "$HOU_IMG" >/dev/null 2>&1; then
  rm -rf /tmp/hou && mkdir -p /tmp/hou
  curl -fL --retry 3 --connect-timeout 20 --max-time 600 -o /tmp/hou/hou.zip \
    "https://github.com/rote66/vendor_intel_proprietary_houdini/archive/${HOU_COMMIT}.zip"
  unzip -q /tmp/hou/hou.zip -d /tmp/hou/x
  SRC=$(find /tmp/hou/x -maxdepth 2 -type d -name 'prebuilts' | head -1)
  echo "   houdini src: $SRC"
  ls "$SRC/lib/libhoudini.so" "$SRC/lib64/libhoudini.so" "$SRC/bin/houdini" || true
  chmod -R +x "$SRC"

  docker create --name houtmp "$REDROID_IMG"
  docker cp "$SRC/." houtmp:/system/
  docker commit houtmp "$HOU_IMG" >/dev/null
  docker rm houtmp >/dev/null
  echo "   derived image $HOU_IMG built"
else
  echo "   $HOU_IMG already exists"
fi
echo "== image phase done =="
