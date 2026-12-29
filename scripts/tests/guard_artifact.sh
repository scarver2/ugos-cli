#!/usr/bin/env bash
# Pack, sign and verify a guard binary, then prove that every kind of altered
# set is refused. Signs with a key made for this run and thrown away after it,
# and sends nothing to a transparency log or any other service.
#
#   scripts/tests/guard_artifact.sh <linux binary>
#
# Run from the root of a clean checkout.
set -euo pipefail
umask 077
binary=$1
tool=scripts/release/guard-artifact.sh
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
commit=$(git rev-parse HEAD)
archive=ugos-guard-x86_64-unknown-linux-gnu.tar.gz
export COSIGN_PASSWORD=''

for name in right other; do
  (cd "$root" && cosign generate-key-pair --output-key-prefix "$name" >/dev/null 2>&1)
done
# A signing configuration that names no service.
cosign signing-config create --out "$root/offline.json"

sign() {
  cosign sign-blob --yes --key "$root/$2.key" --signing-config "$root/offline.json" \
    --bundle "$1/SHA256SUMS.sigstore.json" "$1/SHA256SUMS" >/dev/null 2>&1
}
resum() { (cd "$1" && sha256sum "$archive" provenance.json >SHA256SUMS); }
verify() {
  "$tool" verify "$1" "${2:-$commit}" --key "$root/right.pub" --insecure-ignore-tlog=true
}

"$tool" pack "$binary" "$root/set"
sign "$root/set" right
verify "$root/set"
"$tool" pack "$binary" "$root/again"
cmp "$root/set/SHA256SUMS" "$root/again/SHA256SUMS"
echo "ok: packing twice gives the same files"

passed=0
# refused <what> <expected message> <command...>
refused() {
  local what=$1 expected=$2 output
  shift 2
  if output=$("$@" 2>&1); then
    echo "NOT refused: $what" >&2
    exit 1
  fi
  grep -qF "$expected" <<<"$output" || {
    printf 'refused for another reason: %s\n%s\n' "$what" "$output" >&2
    exit 1
  }
  passed=$((passed + 1))
  echo "ok: refused: $what"
}
# A copy of the good set to alter.
copy() { rm -rf -- "${root:?}/$1" && cp -R "$root/set" "$root/$1"; echo "$root/$1"; }
edit() { jq "$2" "$1/provenance.json" >"$root/edited" && cp "$root/edited" "$1/provenance.json"; }

bad=$(copy archive); echo x >>"$bad/$archive"
refused "altered archive" "a checksum differs" verify "$bad"
bad=$(copy provenance); edit "$bad" '.builder.rustc = "other"'
refused "altered provenance" "a checksum differs" verify "$bad"
bad=$(copy resummed); edit "$bad" '.builder.rustc = "other"'; resum "$bad"
refused "altered and summed again, old signature" "the signature does not hold" verify "$bad"
bad=$(copy stranger); sign "$bad" other
refused "signed with another key" "the signature does not hold" verify "$bad"
bad=$(copy unsigned); rm "$bad/SHA256SUMS.sigstore.json"
refused "no signature" "exactly the four files" verify "$bad"
bad=$(copy extra); touch "$bad/install.sh"
refused "an extra file" "exactly the four files" verify "$bad"
refused "another commit" "does not describe" verify "$root/set" "$(printf '0%.0s' {1..40})"
refused "a shortened commit" "the full commit" verify "$root/set" "${commit:0:12}"
refused "no signer named" "which signer" "$tool" verify "$root/set" "$commit"

# Signed with the right key, but not telling the truth.
bad=$(copy partly); (cd "$bad" && sha256sum "$archive" >SHA256SUMS); sign "$bad" right
refused "a sum file that leaves out the provenance" "does not cover exactly" verify "$bad"
bad=$(copy lying); edit "$bad" '.sha256.binary = "0"'; resum "$bad"; sign "$bad" right
refused "provenance of another binary" "does not describe" verify "$bad"
bad=$(copy more); mkdir "$root/tree"; cp "$binary" "$root/tree/ugos-guard"; touch "$root/tree/more"
tar -C "$root/tree" -czf "$bad/$archive" ugos-guard more; resum "$bad"; sign "$bad" right
refused "an archive with a second file" "holds something else" verify "$bad"

refused "a binary for a newer C library" "newer than 2.2" env GUARD_MAX_GLIBC=2.2 "$tool" check "$binary"
refused "a file that is no program" "is not an ELF file" "$tool" check Cargo.toml
refused "an output that exists" "exists already" "$tool" pack "$binary" "$root/set"
touch untracked-by-guard-artifact-test
trap 'rm -rf -- "$root" untracked-by-guard-artifact-test' EXIT
refused "a changed source tree" "uncommitted changes" "$tool" pack "$binary" "$root/dirty"
echo "$passed altered sets refused"
