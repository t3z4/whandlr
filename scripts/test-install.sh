#!/bin/sh
# Test harness for install.sh, meant for a clean Linux sandbox (for
# example a worker box). It builds a fake release locally, serves it
# over HTTP, and points install.sh at it through WHANDLR_DOWNLOAD_BASE.
#
# Cases:
#   1. fresh install: binary present, --version works, PATH block added once
#   2. re-run: PATH block still appears exactly once (update/repair)
#   3. default install (no --version): resolves the versioned asset name
#      from SHA256SUMS and installs it
#   4. corrupted checksum: install aborts and the old binary is untouched
#   5. --uninstall: binary gone and PATH block gone
#
# Prints PASS/FAIL per case and exits non-zero if any case fails.
# This script is not run as part of CI.

set -u

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(dirname "$SCRIPT_DIR")
INSTALL_SH="$REPO_ROOT/install.sh"
TEST_VERSION="0.6.0"
PORT="${WHANDLR_TEST_PORT:-8791}"

FAILURES=0

pass() { printf 'PASS: %s\n' "$1"; }
fail() { printf 'FAIL: %s\n' "$1"; FAILURES=$((FAILURES + 1)); }

sha_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

count_in_file() {
    # $1 = fixed string, $2 = file; prints occurrence count (0 if no file)
    if [ -f "$2" ]; then
        grep -Fc "$1" "$2" || true
    else
        printf '0\n'
    fi
}

# Detect the platform the same way install.sh does.
os_raw=$(uname -s)
case "$os_raw" in
    Linux)  T_OS="linux" ;;
    Darwin) T_OS="macos" ;;
    *) echo "error: this harness supports Linux and macOS only" >&2; exit 1 ;;
esac
arch_raw=$(uname -m)
case "$arch_raw" in
    x86_64|amd64)  T_ARCH="x86_64" ;;
    aarch64|arm64) T_ARCH="aarch64" ;;
    *) echo "error: unsupported architecture: $arch_raw" >&2; exit 1 ;;
esac

WORK=$(mktemp -d)
SERVER_PID=""
cleanup() {
    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

TEST_HOME="$WORK/home"
INSTALL_DIR_TEST="$TEST_HOME/.local/bin"
ART_DIR="$WORK/release"
mkdir -p "$TEST_HOME" "$INSTALL_DIR_TEST" "$ART_DIR/stage"

# Build the fake release: a dummy whandlr script plus a correct SHA256SUMS.
cat > "$ART_DIR/stage/whandlr" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "--version" ]; then
    echo "whandlr 0.6.0"
    exit 0
fi
echo "whandlr dummy binary"
EOF
chmod +x "$ART_DIR/stage/whandlr"
printf 'whandlr test release\n' > "$ART_DIR/stage/README.md"
printf 'MIT License\n' > "$ART_DIR/stage/LICENSE"

ARTIFACT="whandlr-${TEST_VERSION}-${T_OS}-${T_ARCH}.tar.gz"
tar -czf "$ART_DIR/$ARTIFACT" -C "$ART_DIR/stage" whandlr README.md LICENSE
( cd "$ART_DIR" && sha_of "$ARTIFACT" > .tmp-sum )
awk -v f="$ARTIFACT" '{print $1 "  " f}' "$ART_DIR/.tmp-sum" > "$ART_DIR/SHA256SUMS"
rm -f "$ART_DIR/.tmp-sum"
cp "$ART_DIR/SHA256SUMS" "$WORK/SHA256SUMS.good"

# Serve the fake release over local HTTP.
( cd "$ART_DIR" && exec python3 -m http.server "$PORT" >/dev/null 2>&1 ) &
SERVER_PID=$!

tries=0
while [ "$tries" -lt 50 ]; do
    if command -v curl >/dev/null 2>&1; then
        if curl -fsS "http://127.0.0.1:$PORT/SHA256SUMS" >/dev/null 2>&1; then
            break
        fi
    elif command -v wget >/dev/null 2>&1; then
        if wget -q -O /dev/null "http://127.0.0.1:$PORT/SHA256SUMS" 2>/dev/null; then
            break
        fi
    else
        echo "error: curl or wget is required for the readiness check" >&2
        exit 1
    fi
    tries=$((tries + 1))
    sleep 0.2
done
if [ "$tries" -ge 50 ]; then
    echo "error: local test server did not come up on port $PORT" >&2
    exit 1
fi

run_installer() {
    HOME="$TEST_HOME" \
    SHELL="/bin/bash" \
    WHANDLR_INSTALL_DIR="$INSTALL_DIR_TEST" \
    WHANDLR_DOWNLOAD_BASE="http://127.0.0.1:$PORT" \
    sh "$INSTALL_SH" "$@"
}

RC_FILE="$TEST_HOME/.bashrc"

# Case 1: fresh install.
if run_installer --version "$TEST_VERSION" > "$WORK/case1.log" 2>&1 \
    && [ -x "$INSTALL_DIR_TEST/whandlr" ] \
    && [ "$("$INSTALL_DIR_TEST/whandlr" --version)" = "whandlr 0.6.0" ] \
    && [ "$(count_in_file "$INSTALL_DIR_TEST" "$RC_FILE")" = "1" ]; then
    pass "fresh install: binary installed, version prints, PATH block added once"
else
    fail "fresh install (see $WORK/case1.log while debugging)"
    cat "$WORK/case1.log" >&2 || true
fi

# Case 2: re-run is an update, PATH stays singular.
if run_installer --version "$TEST_VERSION" > "$WORK/case2.log" 2>&1 \
    && [ -x "$INSTALL_DIR_TEST/whandlr" ] \
    && [ "$(count_in_file "$INSTALL_DIR_TEST" "$RC_FILE")" = "1" ]; then
    pass "re-run: install succeeds again, PATH block still appears exactly once"
else
    fail "re-run keeps PATH block singular"
    cat "$WORK/case2.log" >&2 || true
fi

# Case 3: default install (no --version) resolves the asset from SHA256SUMS.
if run_installer > "$WORK/case3.log" 2>&1 \
    && [ -x "$INSTALL_DIR_TEST/whandlr" ] \
    && [ "$("$INSTALL_DIR_TEST/whandlr" --version)" = "whandlr 0.6.0" ]; then
    pass "default install: versioned asset resolved from SHA256SUMS, binary installed"
else
    fail "default install (see $WORK/case3.log while debugging)"
    cat "$WORK/case3.log" >&2 || true
fi

# Case 4: corrupted checksum aborts and leaves the old binary untouched.
before_sum=$(sha_of "$INSTALL_DIR_TEST/whandlr")
printf '0000000000000000000000000000000000000000000000000000000000000000  %s\n' "$ARTIFACT" > "$ART_DIR/SHA256SUMS"
if run_installer --version "$TEST_VERSION" > "$WORK/case4.log" 2>&1; then
    fail "corrupted checksum: installer unexpectedly succeeded"
else
    if [ -x "$INSTALL_DIR_TEST/whandlr" ] && [ "$(sha_of "$INSTALL_DIR_TEST/whandlr")" = "$before_sum" ]; then
        pass "corrupted checksum: install aborted, previous binary untouched"
    else
        fail "corrupted checksum: previous binary was modified or removed"
    fi
fi
cp "$WORK/SHA256SUMS.good" "$ART_DIR/SHA256SUMS"

# Case 5: uninstall removes the binary and the PATH block.
if run_installer --uninstall > "$WORK/case5.log" 2>&1 \
    && [ ! -e "$INSTALL_DIR_TEST/whandlr" ] \
    && [ "$(count_in_file "$INSTALL_DIR_TEST" "$RC_FILE")" = "0" ] \
    && [ "$(count_in_file "# whandlr" "$RC_FILE")" = "0" ]; then
    pass "uninstall: binary removed, PATH block removed"
else
    fail "uninstall removes binary and PATH block"
    cat "$WORK/case5.log" >&2 || true
fi

echo ""
if [ "$FAILURES" -eq 0 ]; then
    echo "All install tests passed."
    exit 0
fi
echo "$FAILURES case(s) failed."
exit 1
