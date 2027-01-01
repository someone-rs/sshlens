#!/bin/sh
# Demo: explain a sample ssh config. Creates throwaway key files in a
# temp HOME so the IdentityFile checks pass; nothing is connected to.
set -eu
cd "$(dirname "$0")/.."
TMPHOME="$(mktemp -d)"
trap 'rm -rf "$TMPHOME"' EXIT
mkdir -p "$TMPHOME/.ssh"
touch "$TMPHOME/.ssh/id_ed25519" "$TMPHOME/.ssh/prod_key"
chmod 600 "$TMPHOME/.ssh/id_ed25519" "$TMPHOME/.ssh/prod_key"
export HOME="$TMPHOME"
export PYTHONPATH="src${PYTHONPATH:+:$PYTHONPATH}"

echo '$ sshlens -F demo/config list'
python3 -m sshlens -F demo/config list
echo
echo '$ sshlens -F demo/config prod-web'
python3 -m sshlens -F demo/config prod-web
echo
echo '$ sshlens -F demo/config check   # exits 1: ForwardAgent warning'
python3 -m sshlens -F demo/config check || true
