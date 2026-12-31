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
  rm -f -- "$root/verified"
  "$tool" verify "$1" "${2:-$commit}" "${3:-$root/right.pub}" "$root/verified"
}

"$tool" pack "$binary" "$root/set"
sign "$root/set" right
verify "$root/set"
cmp "$binary" "$root/verified"
"$tool" pack "$binary" "$root/again"
cmp "$root/set/SHA256SUMS" "$root/again/SHA256SUMS"
echo "ok: packing twice gives the same files"

passed=0
rm -f -- "$root/verified"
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
  [[ ! -e "$root/verified" ]] || { echo "left a binary behind: $what" >&2; exit 1; }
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
refused "a commit that is not here" "not in this repository" verify "$root/set" "$(printf '0%.0s' {1..40})"
other=$(git -c user.name=test -c user.email=test@example.invalid commit-tree -m "another commit" "$commit^{tree}")
refused "another commit" "does not describe" verify "$root/set" "$other"
refused "a shortened commit" "the full commit" verify "$root/set" "${commit:0:12}"
refused "no signer named" "guard-artifact.sh verify" "$tool" verify "$root/set" "$commit"
refused "an option in place of a key" "public key file" verify "$root/set" "$commit" --insecure-ignore-sct
bad=$(copy linked); mv "$bad/$archive" "$root/elsewhere"; ln -s "$root/elsewhere" "$bad/$archive"
refused "a linked file in the set" "not a plain file" verify "$bad"

# Signed with the right key, but not telling the truth.
bad=$(copy partly); (cd "$bad" && sha256sum "$archive" >SHA256SUMS); sign "$bad" right
refused "a sum file that leaves out the provenance" "does not cover exactly" verify "$bad"
# seal <dir>: make sums and signature right for whatever is there now.
seal() { resum "$1"; sign "$1" right; }
bad=$(copy lying); edit "$bad" '.sha256.binary = "0"'; seal "$bad"
refused "provenance of another binary" "does not describe" verify "$bad"
for field in .source.tree .source.cargo_lock_sha256 .builder.image .builder.rust .needs_glibc; do
  bad=$(copy field); edit "$bad" "$field = \"other\""; seal "$bad"
  refused "provenance with another $field" "does not describe" verify "$bad"
done
for text in '' 'not json' '[]' '{}'; do
  bad=$(copy malformed); printf '%s' "$text" >"$bad/provenance.json"; seal "$bad"
  refused "malformed provenance: '$text'" "does not describe" verify "$bad"
done
bad=$(copy twice); cat "$root/set/provenance.json" >>"$bad/provenance.json"; seal "$bad"
refused "provenance given twice" "does not describe" verify "$bad"

# repack <dir> <expected message> <what>: an archive of $root/tree.
tree=$root/tree
repack() {
  (cd "$tree" && tar -czf "$1/$archive" -- *)
  edit "$1" ".sha256.archive = \"$(sha256sum "$1/$archive" | cut -d' ' -f1)\""
  seal "$1"
  refused "$3" "$2" verify "$1"
  rm -rf -- "${tree:?}"; mkdir "$tree"
}
mkdir "$tree"
cp "$binary" "$tree/ugos-guard"; touch "$tree/zz-more"
repack "$(copy more)" "exactly one plain file" "an archive with a second file"
ln -s /bin/sh "$tree/ugos-guard"
repack "$(copy symlink)" "exactly one plain file" "an archive with a link"
mkdir "$tree/ugos-guard"
repack "$(copy folder)" "exactly one plain file" "an archive with a folder"
echo 'not a program' >"$tree/ugos-guard"
repack "$(copy text)" "is not an ELF file" "a signed file that is no program"
# Built without a C library, so there is no version to find.
echo 'int nothing;' | gcc -shared -nostdlib -x c -o "$tree/ugos-guard" -
repack "$(copy nolibc)" "cannot tell which C library" "a signed binary with no C library version"
echo 'int main(void) { return 0; }' | gcc -Wl,--no-as-needed -x c -o "$tree/ugos-guard" - -lcrypt
repack "$(copy library)" "which the NAS may not have" "a signed binary with an unexpected library"

refused "a binary for a newer C library" "newer than 2.2" env GUARD_MAX_GLIBC=2.2 "$tool" check "$binary"
refused "a raised C library limit" "only lower" env GUARD_MAX_GLIBC=2.99 "$tool" check "$binary"
refused "a raised limit in verify" "only lower" env GUARD_MAX_GLIBC=2.99 \
  "$tool" verify "$root/set" "$commit" "$root/right.pub" "$root/verified"
refused "a limit that is no version" "only lower" env GUARD_MAX_GLIBC=any "$tool" check "$binary"

# Nothing that has the output's name is replaced or followed: neither what was
# there before, nor what turns up while the set is being verified.
real_cosign=$(command -v cosign)
mkdir "$root/bin" "$root/late"
cat >"$root/bin/cosign" <<EOF
#!/usr/bin/env bash
"$real_cosign" "\$@" || exit 1
eval "\$APPEARS"
EOF
chmod +x "$root/bin/cosign"
out=$root/late/out
target=$root/late/target
for what in file link dangling folder; do
  case $what in
    file) make="echo mine >'$out'" ;;
    link) make="echo mine >'$target'; ln -s '$target' '$out'" ;;
    dangling) make="ln -s '$target' '$out'" ;;
    folder) make="mkdir '$out'" ;;
  esac
  for when in before during; do
    appears=:
    if [[ $when == before ]]; then
      eval "$make"
      expected="exists already"
    else
      appears=$make
      expected="something has that name"
    fi
    refused "an output that is there $when: $what" "$expected" \
      env PATH="$root/bin:$PATH" APPEARS="$appears" \
      "$tool" verify "$root/set" "$commit" "$root/right.pub" "$out"
    case $what in
      file) [[ ! -L "$out" && $(<"$out") == mine ]] ;;
      link) [[ -L "$out" && $(<"$target") == mine ]] ;;
      dangling) [[ -L "$out" && ! -e "$target" ]] ;;
      folder) [[ -d "$out" && -z $(ls -A "$out") ]] ;;
    esac || { echo "an output was changed: $what, $when" >&2; exit 1; }
    rm -rf -- "${out:?}" "${target:?}"
    [[ -z $(ls -A "$root/late") ]] || { echo "left files behind: $what, $when" >&2; exit 1; }
  done
done
refused "a file that is no program" "is not an ELF file" "$tool" check Cargo.toml
refused "an output that exists" "may exist already" "$tool" pack "$binary" "$root/set"
refused "another build image" "pinned image" env GUARD_BUILD_IMAGE=rust:latest "$tool" pack "$binary" "$root/image"
touch untracked-by-guard-artifact-test
trap 'rm -rf -- "$root" untracked-by-guard-artifact-test' EXIT
refused "a changed source tree" "uncommitted changes" "$tool" pack "$binary" "$root/dirty"
echo "$passed altered or invalid cases refused"
