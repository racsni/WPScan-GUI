#!/usr/bin/env bash

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PID_FILE="$DIR/.wpscan-gui.pid"

if [[ ! -f "$PID_FILE" ]]; then
    echo "[!] No PID file found — WPScan GUI may not be running"
    exit 0
fi

PID=$(cat "$PID_FILE")

if kill -0 "$PID" 2>/dev/null; then
    kill "$PID"
    sleep 1
    if kill -0 "$PID" 2>/dev/null; then
        kill -9 "$PID"
        echo "[✓] Force-killed PID $PID"
    else
        echo "[✓] Stopped PID $PID"
    fi
else
    echo "[!] Process $PID is not running"
fi

rm -f "$PID_FILE"
