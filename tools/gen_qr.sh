#!/usr/bin/env bash
set -euo pipefail

# Offline-capable 6-tap Managed Provisioning Device Owner QR JSON & PNG generator.
# Usage:
#   tools/gen_qr.sh <apk_path> [download_url] [out_png] [out_json]
#   tools/gen_qr.sh --apk <apk_path> [--url <url>] [--out-png <png>] [--out-json <json>] [--out-dir <dir>]

APK_PATH=""
DOWNLOAD_URL="http://192.168.43.1:8080/mobile-debian.apk"
OUT_PNG=""
OUT_JSON=""
OUT_DIR=""

POS_ARGS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --apk)
            APK_PATH="$2"
            shift 2
            ;;
        --url)
            DOWNLOAD_URL="$2"
            shift 2
            ;;
        --out-png)
            OUT_PNG="$2"
            shift 2
            ;;
        --out-json)
            OUT_JSON="$2"
            shift 2
            ;;
        --out-dir)
            OUT_DIR="$2"
            shift 2
            ;;
        -h|--help)
            echo "Usage: $0 <apk_path> [download_url] [out_png] [out_json]"
            echo "       $0 --apk <apk_path> [--url <url>] [--out-png <png>] [--out-json <json>] [--out-dir <dir>]"
            exit 0
            ;;
        *)
            POS_ARGS+=("$1")
            shift
            ;;
    esac
done

if [ -z "$APK_PATH" ] && [ "${#POS_ARGS[@]}" -ge 1 ]; then
    APK_PATH="${POS_ARGS[0]}"
fi
if [ "${#POS_ARGS[@]}" -ge 2 ]; then
    DOWNLOAD_URL="${POS_ARGS[1]}"
fi
if [ -z "$OUT_PNG" ] && [ "${#POS_ARGS[@]}" -ge 3 ]; then
    OUT_PNG="${POS_ARGS[2]}"
fi
if [ -z "$OUT_JSON" ] && [ "${#POS_ARGS[@]}" -ge 4 ]; then
    OUT_JSON="${POS_ARGS[3]}"
fi

if [ -z "$APK_PATH" ] || [ ! -f "$APK_PATH" ]; then
    echo "FATAL: APK file not found: ${APK_PATH:-<missing>}" >&2
    exit 1
fi

DEFAULT_DIR="${OUT_DIR:-$(dirname "$APK_PATH")}"
[ -n "$OUT_PNG" ] || OUT_PNG="$DEFAULT_DIR/substrate-qr.png"
[ -n "$OUT_JSON" ] || OUT_JSON="$DEFAULT_DIR/substrate-qr.json"
mkdir -p "$(dirname "$OUT_PNG")" "$(dirname "$OUT_JSON")"

JSON_PAYLOAD="$(python3 - "$APK_PATH" "$DOWNLOAD_URL" "$OUT_JSON" <<'PY'
import base64
import hashlib
import json
import sys

apk_path, url, out_json = sys.argv[1:4]
h = hashlib.sha256()
with open(apk_path, "rb") as f:
    while True:
        chunk = f.read(1024 * 1024)
        if not chunk:
            break
        h.update(chunk)
checksum = base64.urlsafe_b64encode(h.digest()).rstrip(b"=").decode("ascii")

payload = {
    "android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME": "dev.substrate.debian/.engine.DpmAdmin",
    "android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION": url,
    "android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_CHECKSUM": checksum,
    "android.app.extra.PROVISIONING_LEAVE_ALL_SYSTEM_APPS_ENABLED": True,
    "android.app.extra.PROVISIONING_ALLOW_OFFLINE": True,
    "android.app.extra.PROVISIONING_SKIP_ENCRYPTION": False,
}
text = json.dumps(payload, indent=2) + "\n"
with open(out_json, "w", encoding="utf-8") as f:
    f.write(text)
sys.stdout.write(text)
PY
)"

if command -v qrencode >/dev/null 2>&1; then
    qrencode -t PNG -l M -s 8 -o "$OUT_PNG" < "$OUT_JSON"
else
    # Pure-Python minimal QR PNG fallback via qrcode module if available, else deterministic PNG matrix error
    python3 - "$OUT_JSON" "$OUT_PNG" <<'PY'
import sys
try:
    import qrcode
except ImportError as exc:
    raise SystemExit("qrencode binary missing and python qrcode package unavailable") from exc
with open(sys.argv[1], "r", encoding="utf-8") as f:
    img = qrcode.make(f.read())
img.save(sys.argv[2])
PY
fi

printf '%s\n' "$JSON_PAYLOAD"
echo "[gen_qr] Wrote $OUT_JSON and $OUT_PNG" >&2
