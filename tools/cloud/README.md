# Cloud Frida capture for TikTok Pro 48.1.4 metasec

## Why this layout

The APK ships **armeabi-v7a only** — no arm64. Cloud ARM servers
(AWS Graviton, Oracle Ampere, Neoverse cores) **cannot execute 32-bit
ARM at all** — they are dead ends. The working recipe is:

  x86_64 Ubuntu VM + redroid (Android-in-Docker) + libndktranslation
  (Google's ARM→x86 binary bridge) + Frida **Java-level** hooks.

Java hooks (`ms.bd.o.k.a`) are architecture-independent — they intercept
at ART level and work identically under ARM translation, unlike native
hooks into translated code. `k.a` is the single native down-call through
which every metasec opcode flows, so one hook captures all of it.

## VM requirements

- x86_64, ≥4 vCPU, ≥8 GB RAM, Ubuntu 22.04
- Kernel with binder support (Ubuntu's linux-modules-extra provides it)
- **No KVM needed** — redroid is a container, not a VM. Works on any
  shared-CPU instance (~€5–15/mo: Hetzner CX32, DO 8GB droplet, AWS
  t3.large with linux-aws extra modules).

## Flow

1. `./deploy.sh ubuntu@<vm-ip>` — pushes bundle+APK (~450MB), provisions.
2. `ssh ubuntu@<vm-ip> 'cd ~/tiktok-capture && python3 capture_run.py'`
   — spawns the app with Frida. Trigger feed requests (it signs on its
   own; scrolling helps). Captures land in `capture.jsonl` on the VM.
3. `scp ubuntu@<vm-ip>:~/tiktok-capture/capture.jsonl .`
4. `python3 analyze_capture.py capture.jsonl` — tests scalar hypotheses
   + wire encoding against `tools/metasec_sign.py::xg12`.

## What the capture answers

- `k.a(0x3000001, ...)` records give (url, header-obj-in, String[]-out,
  wall-clock ts) → pins scalar semantics (timestamp? constant? counter?)
  and the X-Gorgon wire encoding (hex/prefix), and shows which headers
  (X-Ladon/X-Argus/X-Khronos/ticket) are static-per-install vs fresh.
- `k.a(0x4000002, ...)` shows the ctx-handle mint pattern.

## Known risks

- TikTok anti-emulation may refuse to boot/network or degrade output.
  Headers are still generated locally even if the server rejects them —
  the capture remains valid for scalar/encoding recovery.
- libndktranslation fetch URL may rot; alternative: extract from
  ChromeOS recovery images or casualsnek's waydroid_script sources.
