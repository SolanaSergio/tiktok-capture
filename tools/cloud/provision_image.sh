#!/bin/bash
# provision_redroid.sh — image phase: pull redroid 11 + bake libndk translation.
# Runs ON the target machine (Ubuntu x86_64, bare VM or GitHub runner).
# Proven recipe per ayasa520/redroid-script: redroid:11.0.0 (NOT _64only —
# armeabi-v7a needs the 32-bit zygote) + libndk at commit 9324a891.
set -euo pipefail
cd "$(dirname "$0")"

REDROID_IMG=redroid/redroid:11.0.0-latest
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
ls /dev/binder* /dev/binderfs/ 2>/dev/null || echo "!! binder device missing"

echo "== [3/7] redroid image =="
timeout 600 docker pull "$REDROID_IMG" || timeout 600 $SUDO docker pull "$REDROID_IMG"

echo "== [4/7] ARM translation (Intel houdini 14.0.0 / GPC @ $HOU_COMMIT) =="
# libndk's JNI trampoline coverage killed the app (unproxied calls, stack
# CHECKs, guest SEGVs) on BOTH the redroid prebuilt AND Google's AVD build —
# same translator everywhere. Houdini is different code: Intel's production
# translator (this build pulled from Google Play Games for PC). prebuilts/*
# overlays onto /system/*; JNI path needs only libhoudini.so as the
# native bridge — binfmt entries are for ARM executables, unused here.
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
