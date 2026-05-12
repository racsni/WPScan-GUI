#!/usr/bin/env bash

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "[*] Restarting WPScan GUI..."
bash "$DIR/stop.sh"
sleep 1
bash "$DIR/start.sh"
