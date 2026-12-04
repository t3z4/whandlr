#!/bin/sh
# whandlr installer for Linux and macOS.
# Usage:
#   sh install.sh [--version <tag>] [--uninstall]
# Environment:
#   WHANDLR_INSTALL_DIR   Install directory (default: ~/.local/bin)
#   WHANDLR_REPO          GitHub repo slug (default: t3z4/whandlr)
#   WHANDLR_DOWNLOAD_BASE Override base URL for release assets (used by tests)

set -eu

VERSION="latest"
UNINSTALL=0
REPO="${WHANDLR_REPO:-t3z4/whandlr}"
INSTALL_DIR="${WHANDLR_INSTALL_DIR:-$HOME/.local/bin}"
DOWNLOAD_BASE="${WHANDLR_DOWNLOAD_BASE:-}"

usage() {
    cat <<EOF
Usage: sh install.sh [options]

Options:
  --version <tag>   Release tag to install (default: latest)
  --uninstall       Remove the whandlr binary and its PATH entry
  -h, --help        Show this help

Environment:
  WHANDLR_INSTALL_DIR   Install directory (default: ~/.local/bin)
  WHANDLR_REPO          GitHub repo slug (default: t3z4/whandlr)
  WHANDLR_DOWNLOAD_BASE Override base URL for release assets
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --uninstall)
            UNINSTALL=1
            shift
            ;;
        --version)
            if [ $# -lt 2 ]; then
                echo "error: --version needs a tag argument" >&2
                exit 1
            fi
            VERSION="$2"
            shift 2
            ;;
        --version=*)
            VERSION="${1#--version=}"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

# Resolve the shell rc file that owns PATH for this user.
rc_file_for_shell() {
    shell_name=$(basename "${SHELL:-sh}")
    case "$shell_name" in
        zsh)  printf '%s\n' "$HOME/.zshrc" ;;
        fish) printf '%s\n' "$HOME/.config/fish/config.fish" ;;
        bash) printf '%s\n' "$HOME/.bashrc" ;;
        *)    printf '%s\n' "$HOME/.profile" ;;
    esac
}

RC_FILE=$(rc_file_for_shell)

remove_path_block() {
    # Remove the PATH line that mentions the install dir, plus a
    # "# whandlr" comment line directly above it. Uses a temp file
    # instead of sed -i, which differs between Linux and macOS.
    if [ ! -f "$RC_FILE" ]; then
        return 0
    fi
    tmp_rc=$(mktemp)
    awk -v dir="$INSTALL_DIR" '
        { buf[NR] = $0; del[NR] = 0 }
        index($0, dir) && $0 ~ /PATH/ {
            del[NR] = 1
            if (NR > 1 && buf[NR-1] == "# whandlr") del[NR-1] = 1
        }
        END { for (i = 1; i <= NR; i++) if (!del[i]) print buf[i] }
    ' "$RC_FILE" > "$tmp_rc"
    mv "$tmp_rc" "$RC_FILE"
}

if [ "$UNINSTALL" -eq 1 ]; then
    if [ -f "$INSTALL_DIR/whandlr" ]; then
        rm -f "$INSTALL_DIR/whandlr"
        echo "Removed $INSTALL_DIR/whandlr"
    else
        echo "No binary found at $INSTALL_DIR/whandlr"
    fi
    remove_path_block
    echo "Removed the whandlr PATH entry from $RC_FILE (if present)."
    echo "Uninstall complete."
    echo ""
    echo "Your daemon data was NOT deleted. Default data location:"
    echo "  $HOME/.local/state/whandlr"
    echo "Remove it manually if you want a full cleanup:"
    echo "  rm -rf \"$HOME/.local/state/whandlr\""
    exit 0
fi

# Detect OS.
os_raw=$(uname -s)
case "$os_raw" in
    Linux)  OS="linux" ;;
    Darwin) OS="macos" ;;
    *)
        echo "error: unsupported operating system: $os_raw" >&2
        echo "This installer supports Linux and macOS. On Windows use install.ps1." >&2
        exit 1
        ;;
esac

# Detect architecture.
arch_raw=$(uname -m)
case "$arch_raw" in
    x86_64|amd64)   ARCH="x86_64" ;;
    aarch64|arm64)  ARCH="aarch64" ;;
    *)
        echo "error: unsupported architecture: $arch_raw" >&2
        echo "This installer supports x86_64 and aarch64 only." >&2
        exit 1
        ;;
esac

# Release assets are named whandlr-<tag>-<os>-<arch>, so for the
# default "latest" install the exact asset name is resolved from the
# release's SHA256SUMS below instead of being constructed here.
if [ -n "$DOWNLOAD_BASE" ]; then
    RELEASE_DIR=$(printf '%s' "$DOWNLOAD_BASE" | sed 's:/*$::')
elif [ "$VERSION" = "latest" ]; then
    RELEASE_DIR="https://github.com/${REPO}/releases/latest/download"
else
    RELEASE_DIR="https://github.com/${REPO}/releases/download/${VERSION}"
fi
SUMS_URL="${RELEASE_DIR}/SHA256SUMS"
ARTIFACT=""
if [ "$VERSION" != "latest" ]; then
    ARTIFACT="whandlr-${VERSION}-${OS}-${ARCH}.tar.gz"
fi

# Pick a download tool.
if command -v curl >/dev/null 2>&1; then
    DOWNLOADER="curl"
elif command -v wget >/dev/null 2>&1; then
    DOWNLOADER="wget"
else
    echo "error: neither curl nor wget was found." >&2
    echo "Install curl or wget first, then run this installer again." >&2
    exit 1
fi

download() {
    # $1 = url, $2 = output file
    if [ "$DOWNLOADER" = "curl" ]; then
        curl -fsSL "$1" -o "$2"
    else
        wget -q -O "$2" "$1"
    fi
}

# Pick a sha256 tool.
if command -v sha256sum >/dev/null 2>&1; then
    SHA_TOOL="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
    SHA_TOOL="shasum"
else
    echo "error: neither sha256sum nor shasum was found." >&2
    echo "Checksum verification is required, so the install cannot continue." >&2
    exit 1
fi

file_sha256() {
    if [ "$SHA_TOOL" = "sha256sum" ]; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

echo "Downloading SHA256SUMS ..."
if ! download "$SUMS_URL" "$TMP_DIR/SHA256SUMS"; then
    echo "error: could not download SHA256SUMS from $SUMS_URL" >&2
    echo "Refusing to install without checksum verification." >&2
    exit 1
fi

if [ "$VERSION" = "latest" ]; then
    ARTIFACT=$(awk -v suf="-${OS}-${ARCH}.tar.gz" '{ name = $2; sub(/^\*/, "", name); if (index(name, "whandlr-") == 1 && substr(name, length(name) - length(suf) + 1) == suf) { print name; exit } }' "$TMP_DIR/SHA256SUMS")
    if [ -z "$ARTIFACT" ]; then
        echo "error: SHA256SUMS lists no whandlr build for ${OS}-${ARCH}." >&2
        echo "Nothing was installed." >&2
        exit 1
    fi
fi
ARTIFACT_URL="${RELEASE_DIR}/${ARTIFACT}"

echo "Downloading $ARTIFACT ..."
if ! download "$ARTIFACT_URL" "$TMP_DIR/$ARTIFACT"; then
    echo "error: download failed: $ARTIFACT_URL" >&2
    exit 1
fi

EXPECTED=$(awk -v f="$ARTIFACT" '{ name = $2; sub(/^\*/, "", name); if (name == f) print $1 }' "$TMP_DIR/SHA256SUMS" | head -n 1)
if [ -z "$EXPECTED" ]; then
    echo "error: no checksum entry for $ARTIFACT in SHA256SUMS." >&2
    echo "Refusing to install without checksum verification." >&2
    exit 1
fi

ACTUAL=$(file_sha256 "$TMP_DIR/$ARTIFACT")
if [ "$ACTUAL" != "$EXPECTED" ]; then
    echo "error: checksum mismatch for $ARTIFACT" >&2
    echo "  expected: $EXPECTED" >&2
    echo "  actual:   $ACTUAL" >&2
    echo "Nothing was installed." >&2
    exit 1
fi
echo "Checksum verified."

mkdir -p "$TMP_DIR/extract"
tar -xzf "$TMP_DIR/$ARTIFACT" -C "$TMP_DIR/extract"

if [ ! -f "$TMP_DIR/extract/whandlr" ]; then
    echo "error: the archive does not contain a whandlr binary." >&2
    echo "Nothing was installed." >&2
    exit 1
fi

mkdir -p "$INSTALL_DIR"
cp "$TMP_DIR/extract/whandlr" "$INSTALL_DIR/whandlr"
chmod +x "$INSTALL_DIR/whandlr"
echo "Installed whandlr to $INSTALL_DIR/whandlr"

# Add the install dir to PATH, once.
add_path_block() {
    if [ -f "$RC_FILE" ] && grep -Fq "$INSTALL_DIR" "$RC_FILE"; then
        echo "PATH entry already present in $RC_FILE, leaving it unchanged."
        return 0
    fi
    rc_dir=$(dirname "$RC_FILE")
    mkdir -p "$rc_dir"
    shell_name=$(basename "${SHELL:-sh}")
    {
        printf '%s\n' "# whandlr"
        if [ "$shell_name" = "fish" ]; then
            printf 'set -gx PATH "%s" $PATH\n' "$INSTALL_DIR"
        else
            printf 'export PATH="%s:$PATH"\n' "$INSTALL_DIR"
        fi
    } >> "$RC_FILE"
    echo "Added $INSTALL_DIR to PATH in $RC_FILE"
}

add_path_block

echo ""
case ":$PATH:" in
    *":$INSTALL_DIR:"*)
        echo "$INSTALL_DIR is already on your PATH in this session."
        ;;
    *)
        echo "$INSTALL_DIR is not on your PATH in this session yet."
        echo "Reload your shell config or open a new terminal:"
        echo "  source \"$RC_FILE\""
        ;;
esac

echo ""
echo "Verifying the installation:"
"$INSTALL_DIR/whandlr" --version
echo "Done. Run 'whandlr --help' to get started."
