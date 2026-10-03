#!/usr/bin/env sh
# N3XA Autonomous Cybersecurity Mesh - Launcher (Linux / macOS)

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "============================================="
echo "     N3XA AUTONOMOUS CYBERSECURITY MESH"
echo "     Real-Time Threat Detection & Defense"
echo "============================================="
echo ""

exec "$SCRIPT_DIR/n3xa" start "$@"
