#!/usr/bin/env bash
# scripts/release/guard-artifact.sh
#
# Pack one ugos-guard Linux binary with its checksums and provenance, and
# verify such a set again before anyone installs it. Publishes, uploads and
# installs nothing.
#
#   guard-artifact.sh check  <binary>
#   guard-artifact.sh pack   <binary> <output-dir>
#   guard-artifact.sh verify <dir> <commit> <cosign verify-blob options...>
#
# A set is exactly four files:
#   ugos-guard-<target>.tar.gz   the binary, nothing else
#   provenance.json              what was built from what, with what
#   SHA256SUMS                   covers both
#   SHA256SUMS.sigstore.json     the signature over SHA256SUMS, made apart
#
# Needs git, jq, cosign (verify) and GNU tar, coreutils and binutils.
set -euo pipefail

target=x86_64-unknown-linux-gnu
archive="ugos-guard-$target.tar.gz"
# The oldest C library the guard must run on, and so the newest it may need.
max_glibc=${GUARD_MAX_GLIBC:-2.36}

fail() { echo "guard-artifact: $*" >&2; exit 1; }

# The highest GLIBC version in a symbol table.
needed_glibc() {
  grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sed 's/^GLIBC_//' | sort -Vu | tail -1
}

check() {
  local header symbols needed library
  header=$(readelf -hW "$1") || fail "$1 is not an ELF file"
  grep -q 'Machine:.*X86-64' <<<"$header" || fail "$1 is not built for x86-64"
  symbols=$(objdump -T "$1") || fail "cannot read the symbols of $1"
  # Private symbols tie a binary to one build of the C library.
  [[ "$symbols" != *GLIBC_PRIVATE* ]] || fail "$1 uses private C library symbols"
  needed=$(needed_glibc <<<"$symbols") || true
  [[ -n "$needed" ]] || fail "cannot tell which C library $1 needs"
  [[ $(printf '%s\n' "$needed" "$max_glibc" | sort -V | tail -1) == "$max_glibc" ]] ||
    fail "$1 needs GLIBC $needed, newer than $max_glibc"
  while read -r library; do
    case "$library" in
      libc.so.6 | libm.so.6 | libgcc_s.so.1 | ld-linux-x86-64.so.2) ;;
      *) fail "$1 needs $library, which the NAS may not have" ;;
    esac
  done < <(readelf -dW "$1" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')
  echo "$needed"
}

digest() { sha256sum "$1" | cut -d' ' -f1; }

pack() {
  local binary=$1 out=$2 needed epoch stage
  needed=$(check "$binary")
  [[ -z $(git status --porcelain) ]] || fail "the source tree has uncommitted changes"
  [[ ! -e "$out" ]] || fail "$out exists already"
  mkdir -p "$out"
  epoch=$(git log -1 --format=%ct)
  stage=$(mktemp -d)
  # shellcheck disable=SC2064 # expand now: the variable is local
  trap "rm -rf -- '$stage'" EXIT
  install -m 0755 "$binary" "$stage/ugos-guard"
  # The same binary always gives the same archive.
  tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
    -C "$stage" -cf - ugos-guard | gzip -n >"$out/$archive"
  jq -n \
    --arg commit "$(git rev-parse HEAD)" --arg tree "$(git rev-parse 'HEAD^{tree}')" \
    --arg lock "$(digest Cargo.lock)" --arg rustc "$(rustc -V)" \
    --arg image "${GUARD_BUILD_IMAGE:?name the build image, with its digest}" \
    --arg target "$target" --arg glibc "$needed" \
    --arg binary "$(digest "$binary")" --arg archive "$(digest "$out/$archive")" \
    '{schema: 1, name: "ugos-guard", target: $target, needs_glibc: $glibc,
      source: {commit: $commit, tree: $tree, cargo_lock_sha256: $lock},
      builder: {image: $image, rustc: $rustc},
      sha256: {binary: $binary, archive: $archive}}' >"$out/provenance.json"
  (cd "$out" && sha256sum "$archive" provenance.json >SHA256SUMS)
}

verify() {
  local dir=$1 commit=$2 stage
  shift 2
  (($#)) || fail "say which signer to trust"
  [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || fail "give the full commit to expect"
  # The set first, so nothing unexplained lies beside what is verified.
  [[ $(cd "$dir" && find . -mindepth 1 | LC_ALL=C sort) == \
    "$(printf './%s\n' SHA256SUMS SHA256SUMS.sigstore.json provenance.json "$archive")" ]] ||
    fail "$dir does not hold exactly the four files of a set"
  # Then the signature: until it holds, no other file means anything.
  cosign verify-blob --bundle "$dir/SHA256SUMS.sigstore.json" "$@" "$dir/SHA256SUMS" ||
    fail "the signature does not hold"
  [[ $(cut -d' ' -f3 "$dir/SHA256SUMS") == "$(printf '%s\n' "$archive" provenance.json)" ]] ||
    fail "SHA256SUMS does not cover exactly the archive and its provenance"
  (cd "$dir" && sha256sum --check --strict --quiet SHA256SUMS) || fail "a checksum differs"

  [[ $(tar -tzf "$dir/$archive") == ugos-guard ]] || fail "the archive holds something else"
  stage=$(mktemp -d)
  # shellcheck disable=SC2064 # expand now: the variable is local
  trap "rm -rf -- '$stage'" EXIT
  tar -xzf "$dir/$archive" -C "$stage" --no-same-owner
  [[ -f "$stage/ugos-guard" && ! -L "$stage/ugos-guard" ]] || fail "the archive holds no plain file"
  jq -e --arg commit "$commit" --arg target "$target" \
    --arg binary "$(digest "$stage/ugos-guard")" --arg archive "$(digest "$dir/$archive")" \
    --arg glibc "$(check "$stage/ugos-guard")" \
    '.schema == 1 and .name == "ugos-guard" and .target == $target
      and .source.commit == $commit and .needs_glibc == $glibc
      and .sha256 == {binary: $binary, archive: $archive}' \
    "$dir/provenance.json" >/dev/null || fail "the provenance does not describe this binary and commit"
  echo "verified: ugos-guard from $commit"
}

case "${1-} $#" in
  "check 2") check "$2" ;;
  "pack 3") pack "$2" "$3" ;;
  "verify "*) (($# >= 3)) || fail "usage: verify <dir> <commit> <cosign options...>"; shift; verify "$@" ;;
  *) sed -n '7,9s/^# *//p' "$0" >&2; exit 2 ;;
esac
