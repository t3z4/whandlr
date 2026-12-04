#!/bin/sh
# Public text gate for the whandlr repository.
#
# Fails (exit 1) when any tracked public file contains:
#   1. an em dash character,
#   2. an Indonesian word or phrase from the forbidden list (the repo is
#      English only), including the retired Indonesian skill names,
#   3. a reference to internal research material.
#
# Run before pushing. This script excludes itself (it must name the
# forbidden strings to search for them).

set -u

cd "$(dirname "$0")/.." || exit 1

SELF="scripts/check-public-text.sh"
fail=0

report() {
    echo "FAIL: $1" >&2
    fail=1
}

files=$(git ls-files | grep -v "^$SELF\$")

# 1. Em dash (U+2014) in file contents.
hits=$(printf '%s\n' "$files" | xargs grep -In "—" 2>/dev/null || true)
if [ -n "$hits" ]; then
    report "em dash found:"
    printf '%s\n' "$hits" >&2
fi

# 2. Forbidden Indonesian words and phrases (word boundaries, so English
#    words like "draft" never match "draf").
words="cek pesan draf balas ringkasan harian cari kirim massal yang dan dari untuk dengan adalah tidak saya kamu bisa akan sudah belum"
for word in $words; do
    hits=$(printf '%s\n' "$files" | xargs grep -Inwi "$word" 2>/dev/null || true)
    if [ -n "$hits" ]; then
        report "forbidden Indonesian word '$word' found:"
        printf '%s\n' "$hits" >&2
    fi
done

phrases="cek pesan|kirim massal|whandlr-cek-pesan|whandlr-draf-balas|whandlr-ringkasan-harian|whandlr-cari-pesan|whandlr-kirim-massal|whandlr-check-inbox|whandlr-draft-reply|whandlr-daily-summary|whandlr-search-messages|whandlr-bulk-send"
hits=$(printf '%s\n' "$files" | xargs grep -InE "$phrases" 2>/dev/null || true)
if [ -n "$hits" ]; then
    report "forbidden Indonesian phrase or retired skill name found:"
    printf '%s\n' "$hits" >&2
fi

# Forbidden words in tracked paths themselves (folder and file names).
path_hits=$(printf '%s\n' "$files" | grep -iE "cek-pesan|draf-balas|ringkasan-harian|cari-pesan|kirim-massal|whandlr-check-inbox|whandlr-draft-reply|whandlr-daily-summary|whandlr-search-messages|whandlr-bulk-send" || true)
if [ -n "$path_hits" ]; then
    report "retired Indonesian skill name in a tracked path:"
    printf '%s\n' "$path_hits" >&2
fi

# 3. Internal research references must never leak into the public repo.
internal="internal-notes|whandlr-scratch|riset"
hits=$(printf '%s\n' "$files" | xargs grep -InE "$internal" 2>/dev/null || true)
if [ -n "$hits" ]; then
    report "internal research reference found:"
    printf '%s\n' "$hits" >&2
fi

if [ "$fail" -ne 0 ]; then
    echo "public text gate: FAILED" >&2
    exit 1
fi

echo "public text gate: clean"
exit 0
