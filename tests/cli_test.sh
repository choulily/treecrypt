#!/usr/bin/env bash
set -euo pipefail

BIN="${1:?treecrypt binary path required}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/treecrypt-cli.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

mkdir -p "$WORK/src/a/b/c/d" "$WORK/src/emptydir"
printf 'hello a\n' > "$WORK/src/a/filea.txt"
printf 'hello b\n' > "$WORK/src/a/b/fileb.txt"
head -c 1000 /dev/urandom > "$WORK/src/a/b/c/filec.bin"
head -c 150000 /dev/urandom > "$WORK/src/a/b/c/big.iso"
head -c 30000 /dev/urandom > "$WORK/src/a/b/c/d/mid1.bin"
head -c 30000 /dev/urandom > "$WORK/src/a/b/c/d/mid2.bin"
printf 'dash\n' > "$WORK/src/a/b/c/d/-dash.txt"
printf 'at\n' > "$WORK/src/a/b/c/d/@at.txt"
: > "$WORK/src/a/b/c/d/empty.txt"

"$BIN" keygen "$WORK/key" >/dev/null
test "$(stat -c '%a' "$WORK/key")" = "600" || fail "key file permissions"

UPLOAD_LOG="$WORK/uploads.log"
export TREECRYPT_UPLOAD_LOG="$UPLOAD_LOG"
"$BIN" encrypt \
    --keyfile "$WORK/key" \
    --solo-size 64K --group-size 40K --part-size 100K --sidecar-max 100K \
    --upload-cmd 'echo "$TREECRYPT_PART" >> "$TREECRYPT_UPLOAD_LOG"' \
    "$WORK/src" "$WORK/enc" >"$WORK/encrypt.out" 2>"$WORK/encrypt.err" || {
        cat "$WORK/encrypt.err" >&2; fail "encrypt command failed";
    }
# Env var TREECRYPT_UPLOAD_LOG is inherited from the test process; export it above.
test -f "$WORK/enc/.treecrypt/treecrypt.db" || fail "missing vault database"
test -d "$WORK/enc/.treecrypt/parts" || fail "missing part manifests"
test "$(find "$WORK/enc" -name '*.7z' | wc -l)" -ge 2 || fail "no archives created"
test -s "$UPLOAD_LOG" || fail "part upload hook did not run"

# No source names may be visible in archive bytes or the DB bytes.
if grep -R -a -E -l 'filea\.txt|big\.iso|mid1\.bin|emptydir' "$WORK/enc" >/dev/null 2>&1; then
    fail "plaintext source filename leaked into encrypted output"
fi

"$BIN" list --keyfile "$WORK/key" "$WORK/enc" >"$WORK/list.out"
grep -q 'filea.txt' "$WORK/list.out" || fail "list missing file"
"$BIN" list --keyfile "$WORK/key" --search 'mid1' "$WORK/enc" >"$WORK/search.out"
grep -q 'mid1.bin' "$WORK/search.out" || fail "search failed"
"$BIN" info --keyfile "$WORK/key" "$WORK/enc" >"$WORK/info.out"
grep -q 'files:' "$WORK/info.out" || fail "info failed"
"$BIN" verify --keyfile "$WORK/key" "$WORK/enc" >/dev/null 2>&1 || fail "verify failed"

"$BIN" decrypt --keyfile "$WORK/key" "$WORK/enc" "$WORK/restored" >/dev/null
diff -r "$WORK/src" "$WORK/restored" >/dev/null || fail "round-trip mismatch"

# Existing output must not be overwritten without --overwrite.
if "$BIN" decrypt --keyfile "$WORK/key" "$WORK/enc" "$WORK/restored" >/dev/null 2>&1; then
    fail "decrypt overwrote output without --overwrite"
fi
"$BIN" decrypt --keyfile "$WORK/key" --path a/filea.txt "$WORK/enc" "$WORK/selected" >/dev/null
test "$(cat "$WORK/selected/a/filea.txt")" = "hello a" || fail "selective decrypt mismatch"

# Wrong key must fail closed.
"$BIN" keygen "$WORK/wrong-key" >/dev/null
if "$BIN" list --keyfile "$WORK/wrong-key" "$WORK/enc" >/dev/null 2>&1; then
    fail "wrong key unlocked vault"
fi

# Incremental adds new/changed files and remains decryptable.
printf 'new file\n' > "$WORK/src/a/new.txt"
printf 'changed b\n' > "$WORK/src/a/b/fileb.txt"
"$BIN" encrypt --keyfile "$WORK/key" --incremental \
    --solo-size 64K --group-size 40K --sidecar-max 0 \
    "$WORK/src" "$WORK/enc" >/dev/null
"$BIN" decrypt --keyfile "$WORK/key" "$WORK/enc" "$WORK/restored2" >/dev/null
diff -r "$WORK/src" "$WORK/restored2" >/dev/null || fail "incremental round-trip mismatch"

# In-place mode: copy, encrypt in place, decrypt, compare.
cp -a "$WORK/src" "$WORK/inplace-src"
cp -a "$WORK/src" "$WORK/inplace-original"
"$BIN" encrypt --keyfile "$WORK/key" --in-place \
    --solo-size 64K --group-size 40K --sidecar-max 0 \
    "$WORK/inplace-src" >/dev/null
test ! -e "$WORK/inplace-src/a/filea.txt" || fail "in-place left plaintext file"
test -e "$WORK/inplace-src/.treecrypt/treecrypt.db" || fail "in-place missing db"
"$BIN" decrypt --keyfile "$WORK/key" "$WORK/inplace-src" "$WORK/inplace-restored" >/dev/null
diff -r "$WORK/inplace-original" "$WORK/inplace-restored" >/dev/null || fail "in-place round-trip mismatch"

echo "CLI tests passed"
