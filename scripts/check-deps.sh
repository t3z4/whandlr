#!/bin/sh
# Dependency boundary gate: the protocol library may only appear under whandlr-wa.
set -eu
tree=$(cargo tree --workspace --edges normal 2>/dev/null)
bad=$(printf '%s\n' "$tree" | grep -B2 "whatsapp-rust" | grep -v "whandlr-wa" | grep "whandlr-" | grep -v "whatsapp" || true)
# Simpler structural check: only whandlr-wa's manifest may name the dependency.
hits=$(grep -rl "whatsapp-rust" crates/*/Cargo.toml | grep -v "crates/whandlr-wa/Cargo.toml" || true)
if [ -n "$hits" ]; then
  echo "whatsapp-rust dependency found outside whandlr-wa: $hits" >&2
  exit 1
fi
if grep -rn "unbounded_channel" crates/*/src/ >/dev/null 2>&1; then
  echo "unbounded_channel is forbidden in this workspace" >&2
  exit 1
fi
echo "dependency boundaries ok"
