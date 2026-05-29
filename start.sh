#!/usr/bin/env bash
set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PID_FILE="$DIR/.wpscan-gui.pid"

if [[ -f "$PID_FILE" ]]; then
    OLD_PID=$(cat "$PID_FILE")
    if kill -0 "$OLD_PID" 2>/dev/null; then
        echo "[!] WPScan GUI is already running (PID $OLD_PID)"
        exit 1
    else
        rm -f "$PID_FILE"
    fi
fi

echo "[*] Starting WPScan GUI..."
nohup python3 "$DIR/app.py" > "$DIR/wpscan-gui.log" 2>&1 &
echo $! > "$PID_FILE"

PORT=""
for i in $(seq 1 20); do
    sleep 0.5
    PORT=$(grep -oP 'http://localhost:\K[0-9]+' "$DIR/wpscan-gui.log" 2>/dev/null | head -1)
    [[ -n "$PORT" ]] && break
done
if kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    echo "[✓] Started — PID $(cat "$PID_FILE") — http://localhost:${PORT}"
else
    echo "[✗] Failed to start. Check wpscan-gui.log"
    rm -f "$PID_FILE"
    exit 1
fi
