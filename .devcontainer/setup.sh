#!/bin/sh
# Codespaces setup: install Blurex and run a smoke test.
set -eu
python3 -m pip install -e .
mkdir -p /tmp/blorex-data
blorexctl init --data-dir /tmp/blorex-data || true
blorexctl scan --data-dir /tmp/blorex-data
blorexctl status --data-dir /tmp/blorex-data
blorexctl verify --data-dir /tmp/blorex-data
echo "BLOREX CODESPACES SMOKE TEST OK"
