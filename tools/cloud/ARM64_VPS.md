# ARM64 VPS fallback — native arm32 execution for Frida hooks

If GitHub `ubuntu-24.04-arm` becomes unavailable, any ARM64 host with an
AArch32-capable CPU runs this pipeline identically (TRANSLATOR=none).

## Requirements
- ARM64 Linux host where CPU supports AArch32 EL0:
  - Ampere Altra / Altra Max (OCI, Azure Cobalt uses Neoverse N2 — OK)
  - AWS Graviton2/Graviton3 — OK; Graviton4 = aarch64-only, will NOT work
  - Apple Silicon under Linux VM — works via qemu/UTM
- Docker + `linux-modules-extra` for binder (or `sudo modprobe binder_linux`)

## Quick check
    getconf -a | grep -i aarch32 || cat /proc/cpuinfo | grep -m1 "CPU architecture"
    # binfmt probe: file must show ELF 32-bit ARM executable runs:
    #   echo test > /tmp/x; arm-linux-gnueabi-gcc -static -o /tmp/x /tmp/x.c; /tmp/x

## Recipe (mirrors capture.yml)
    git clone <repo> && cd tiktok-capture
    gh release download apk -p apk.tar -O /tmp/apk.tar
    mkdir -p tools/cloud/apk/splits && tar xf /tmp/apk.tar -C tools/cloud/apk --strip-components=1
    TRANSLATOR=none bash tools/cloud/provision_image.sh
    TRANSLATOR=none bash tools/cloud/provision_device.sh
    cd tools/cloud && python3 capture_run.py 480

ablist check: `docker exec redroid getprop ro.product.cpu.abilist` should show
`arm64-v8a,armeabi-v7a,armeabi` — no native-bridge props needed.
Frida: provision_device installs `frida-server-arm` :27042 + `-arm64` :27043.
