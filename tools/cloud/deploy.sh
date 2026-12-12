#!/bin/bash
# deploy.sh — run FROM this Mac: pushes the capture bundle + APK to the VM
# and runs provisioning. Usage: ./deploy.sh user@vm-ip
set -euo pipefail
HOST="${1:?usage: ./deploy.sh user@vm-ip}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

echo "== uploading capture bundle =="
ssh "$HOST" 'mkdir -p ~/tiktok-capture/apk/splits'
rsync -a "$ROOT/tools/cloud/" "$HOST:~/tiktok-capture/"
rsync -a --progress "$ROOT/artifacts/apk/TikTok_Pro-48.1.4.apk" "$HOST:~/tiktok-capture/apk/"
rsync -a --progress "$ROOT/artifacts/apk/splits/" "$HOST:~/tiktok-capture/apk/splits/"
rsync -a "$ROOT/tools/metasec_sign.py" "$HOST:~/tiktok-capture/"

echo "== provisioning on VM =="
ssh "$HOST" 'chmod +x ~/tiktok-capture/provision_redroid.sh && cd ~/tiktok-capture && ./provision_redroid.sh'

echo "== done — capture with: ssh $HOST 'cd ~/tiktok-capture && python3 capture_run.py'"
