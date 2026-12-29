#!/usr/bin/env bash
# scripts/release/guard-artifact.sh
#
# Pack one ugos-guard Linux binary with its checksums and provenance, and
# verify such a set again before anyone installs it. Publishes, uploads and
# installs nothing. Run from a clone of this repository.
#
#   guard-artifact.sh check  <binary>
#   guard-artifact.sh pack   <binary> <output-dir>
#   guard-artifact.sh verify <dir> <commit> <cosign public key> <output-file>
#
# A set is exactly four plain files:
#   ugos-guard-<target>.tar.gz   the binary, nothing else
#   provenance.json              what was built from what, with what
#   SHA256SUMS                   covers both
#   SHA256SUMS.sigstore.json     the signature over SHA256SUMS, made apart
#
# `verify` works on its own copy and writes the binary it verified to a new
# file, never over an existing one. Use that file, not the one in the archive,
# and give a directory that nobody else can write to.
#
# `verify` trusts whoever holds the key it is given. That is enough for a test
# key; it does not decide who may sign a real release.
#
# Needs git, jq, cosign (verify) and GNU tar, coreutils and binutils.
set -euo pipefail
umask 077

target=x86_64-unknown-linux-gnu
archive="ugos-guard-$target.tar.gz"
members=("$archive" provenance.json SHA256SUMS SHA256SUMS.sigstore.json)
# The only image the guard is built in, the same as in ci.yml.
build_image=docker.io/library/rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d
# The oldest C library the guard must run on, and so the newest it may need.
# GUARD_MAX_GLIBC can lower this for a test, never raise it.
max_glibc=2.36

fail() { echo "guard-artifact: $*" >&2; exit 1; }
digest() { sha256sum "$1" | cut -d' ' -f1; }

if [[ -n "${GUARD_MAX_GLIBC-}" ]]; then
  [[ "$GUARD_MAX_GLIBC" =~ ^[0-9]+(\.[0-9]+)+$ &&
    $(printf '%s\n' "$GUARD_MAX_GLIBC" "$max_glibc" | sort -V | tail -1) == "$max_glibc" ]] ||
    fail "GUARD_MAX_GLIBC can only lower the limit of $max_glibc"
  max_glibc=$GUARD_MAX_GLIBC
fi

# Print the C library version a binary needs, or fail.
check() {
  local header symbols dynamic needed library
  header=$(readelf -hW "$1" 2>&1) || fail "$1 is not an ELF file"
  grep -q 'Machine:.*X86-64' <<<"$header" || fail "$1 is not built for x86-64"
  symbols=$(objdump -T "$1") || fail "cannot read the symbols of $1"
  dynamic=$(readelf -dW "$1") || fail "cannot read the libraries $1 needs"
  # Private symbols tie a binary to one build of the C library.
  [[ "$symbols" != *GLIBC_PRIVATE* ]] || fail "$1 uses private C library symbols"
  needed=$(grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' <<<"$symbols" | sed 's/^GLIBC_//' | sort -Vu | tail -1) || true
  [[ -n "$needed" ]] || fail "cannot tell which C library $1 needs"
  [[ $(printf '%s\n' "$needed" "$max_glibc" | sort -V | tail -1) == "$max_glibc" ]] ||
    fail "$1 needs GLIBC $needed, newer than $max_glibc"
  while read -r library; do
    case "$library" in
      libc.so.6 | libm.so.6 | libgcc_s.so.1 | ld-linux-x86-64.so.2 | '') ;;
      *) fail "$1 needs $library, which the NAS may not have" ;;
    esac
  done <<<"$(sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' <<<"$dynamic")"
  echo "$needed"
}

# The provenance of a binary built from a commit. Everything about the source
# comes from this repository, so that `verify` can work it out again.
provenance() {
  local commit=$1 needed=$2 binary=$3 packed=$4 tree lock toolchain
  tree=$(git rev-parse --verify --quiet "$commit^{tree}") || fail "commit $commit is not in this repository"
  lock=$(git show "$commit:Cargo.lock" | sha256sum | cut -d' ' -f1) || fail "cannot read Cargo.lock of $commit"
  toolchain=$(git show "$commit:rust-toolchain.toml" | awk -F '"' '/^channel = / { print $2 }') ||
    fail "cannot read the toolchain of $commit"
  jq -n --arg commit "$commit" --arg tree "$tree" --arg lock "$lock" --arg toolchain "$toolchain" \
    --arg image "$build_image" --arg target "$target" --arg glibc "$needed" \
    --arg binary "$binary" --arg archive "$packed" \
    '{schema: 1, name: "ugos-guard", target: $target, needs_glibc: $glibc,
      source: {commit: $commit, tree: $tree, cargo_lock_sha256: $lock},
      builder: {image: $image, rust: $toolchain},
      sha256: {binary: $binary, archive: $archive}}'
}

pack() {
  local binary=$1 out=$2 needed commit epoch
  needed=$(check "$binary") || exit 1
  [[ -z $(git status --porcelain) ]] || fail "the source tree has uncommitted changes"
  [[ "${GUARD_BUILD_IMAGE-}" == "$build_image" ]] || fail "not built in the pinned image"
  [[ $(rustc -V) == "rustc $(awk -F '"' '/^channel = / { print $2 }' rust-toolchain.toml) "* ]] ||
    fail "not built with the pinned toolchain"
  mkdir "$out" || fail "cannot make $out; it may exist already"
  commit=$(git rev-parse HEAD)
  epoch=$(git log -1 --format=%ct)
  install -m 0755 "$binary" "$stage/ugos-guard"
  # The same binary always gives the same archive.
  tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
    -C "$stage" -cf - ugos-guard | gzip -n >"$out/$archive"
  provenance "$commit" "$needed" "$(digest "$stage/ugos-guard")" "$(digest "$out/$archive")" \
    >"$out/provenance.json"
  (cd "$out" && sha256sum "$archive" provenance.json >SHA256SUMS)
}

verify() {
  local dir=$1 commit=$2 key=$3 out=$4 name listing needed
  [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || fail "give the full commit to expect"
  [[ -f "$key" ]] || fail "the signer must be given as a public key file"
  [[ ! -e "$out" && ! -L "$out" ]] || fail "$out exists already"
  # Exactly the four plain files, then only this script's own copy of them, so
  # that nothing can change between a check and the use of what it checked.
  [[ $(cd "$dir" && find . -mindepth 1 | LC_ALL=C sort) == \
    "$(printf './%s\n' "${members[@]}" | LC_ALL=C sort)" ]] ||
    fail "$dir does not hold exactly the four files of a set"
  mkdir "$stage/set"
  for name in "${members[@]}"; do
    [[ -f "$dir/$name" && ! -L "$dir/$name" ]] || fail "$name is not a plain file"
    cp -P -- "$dir/$name" "$stage/set/$name"
    [[ -f "$stage/set/$name" && ! -L "$stage/set/$name" ]] || fail "$name is not a plain file"
  done
  cp -- "$key" "$stage/key.pub"
  dir=$stage/set

  # The signature first: until it holds, no other file means anything. A bare
  # key leaves no entry in a public log to look for. A real release needs a
  # signer that is decided on, and gets its own mode here then.
  cosign verify-blob --key "$stage/key.pub" --insecure-ignore-tlog=true \
    --bundle "$dir/SHA256SUMS.sigstore.json" "$dir/SHA256SUMS" ||
    fail "the signature does not hold"
  [[ $(cut -d' ' -f3 "$dir/SHA256SUMS") == "$(printf '%s\n' "$archive" provenance.json)" ]] ||
    fail "SHA256SUMS does not cover exactly the archive and its provenance"
  (cd "$dir" && sha256sum --check --strict --quiet SHA256SUMS) || fail "a checksum differs"

  # One plain file by that name, read out rather than unpacked, so that no
  # link or path in the archive can reach anything.
  listing=$(tar -tvzf "$dir/$archive") || fail "the archive cannot be read"
  [[ "$listing" == -* && $(wc -l <<<"$listing") -eq 1 && $(tar -tzf "$dir/$archive") == ugos-guard ]] ||
    fail "the archive does not hold exactly one plain file, ugos-guard"
  tar -xzOf "$dir/$archive" ugos-guard >"$stage/ugos-guard" || fail "the archive cannot be read"
  needed=$(check "$stage/ugos-guard") || fail "the signed binary is not usable"
  provenance "$commit" "$needed" "$(digest "$stage/ugos-guard")" "$(digest "$dir/$archive")" \
    >"$stage/expected.json" || fail "cannot work out the expected provenance"
  cmp -s "$stage/expected.json" "$dir/provenance.json" ||
    fail "the provenance does not describe this binary and commit"
  # Written in full beside its place, then linked there. Linking fails if
  # anything has that name by now, a dangling link included, and follows none.
  staged=$(mktemp "$(dirname -- "$out")/.ugos-guard.XXXXXX") || fail "cannot write beside $out"
  cat "$stage/ugos-guard" >"$staged"
  chmod 0755 "$staged"
  ln -T -- "$staged" "$out" || fail "$out was not written; something has that name"
  echo "verified: ugos-guard from $commit, written to $out"
}

stage=$(mktemp -d)
staged=''
trap 'rm -rf -- "$stage"; [[ -z "$staged" ]] || rm -f -- "$staged"' EXIT
case "${1-} $#" in
  "check 2") check "$2" ;;
  "pack 3") pack "$2" "$3" ;;
  "verify 5") verify "$2" "$3" "$4" "$5" ;;
  *) sed -n '8,10s/^# *//p' "$0" >&2; exit 2 ;;
esac
