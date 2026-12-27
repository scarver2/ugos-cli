<!-- docs/rust-baseline.md -->
# Rust baseline for the UGOS CLI fork

[Contributing](../CONTRIBUTING.md) · [Issue 1](https://github.com/scarver2/ugos-cli/issues/1) · [Source baseline](https://github.com/scarver2/ugos-cli/tree/8797f1cdee29fa2bd976a87b2fced7d0d7309b8c)

## Reproduce the checks

The starting revision is `8797f1cdee29fa2bd976a87b2fced7d0d7309b8c` on
2026-12-23. The original and fixed Cargo.lock SHA-256 is
`b59fad29a3361b4b9faa86f01856e774b1c938b696e7928148a601272f32df94`.

| Input | Local observation |
| --- | --- |
| Host | macOS 27.3 build 26C62, aarch64-apple-darwin |
| Compiler | Homebrew rustc 1.100.1 (20ddd01716a87c0fcf06ae4752d85a4abc15bcdf), LLVM 23.1.8 |
| Tools | Cargo 1.100.1 (3acc79c0c), rustfmt 1.11.0, Clippy 0.1.100, cargo-deny 0.22.1 |
| Workspace | 0.29.0, edition 2024, resolver 3, minimum Rust 1.98 |
| Advisory snapshot | [RustSec 6c06395](https://github.com/RustSec/advisory-db/tree/6c06395c4661f1b5e775137d274fe4a5b7bab578) |

Use a clean checkout with the toolchain in [rust-toolchain.toml](../rust-toolchain.toml).
Check for a shell-level RUSTUP_TOOLCHAIN override. The local Homebrew tools
above were selected explicitly. Install cargo-deny 0.22.1 using its verified
release asset or `cargo install cargo-deny --version 0.22.1 --locked`.
Keep registry, crate and advisory caches from the same run for replay.

```sh
# With network access for missing crates and current advisory data
bin/rust-baseline --locked
# With populated caches and local loopback available for mock services
bin/rust-baseline
```

The second command uses frozen Cargo resolution. A frozen run can miss new
advisories. Record the advisory checkout revision with the log. Updating the
database or registry index can change advisory or yank results even with
identical Cargo.lock bytes. No test requires NAS credentials.

The starting build, all 709 workspace tests, formatting and strict Clippy
passed locally. The original host lacked cargo-deny. Verified temporary
binaries 0.22.1 and 0.22.3 both reported five wildcard dependencies in four
manifests. CLI used guard and a test-only MCP dependency, grant and MCP used
guard, and guard used client. Versioned workspace paths now cover those
edges and the two existing client requirements. The wildcard ban remains
enabled. All four deny checks now pass. Cargo still warns about the
unused workspace homepage.

## Dependencies and policy

The graph contains five local packages plus 302 checksummed crates.io
entries. Only ugos-client is publishable. The other packages are ugos-cli,
ugos-mcp, ugos-guard and ugos-grant. All five use GPL-3.0-or-later.
Weekly Dependabot groups Cargo and Actions minor/patch updates separately
and tracks Rust separately. Review major changes on their own.

- [RustSec 2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html)
  reports unmaintained chrono 0.4.45 through rmcp 3.12.1 and schemars 1.2.3.
  Checking all transitive maintenance notices with the exception removed
  reproduced this single finding. The existing exception remains until both
  paths disappear or RustSec withdraws it. Recheck with
  `cargo tree --locked -i chrono` on each update.
- Duplicate warnings are getrandom 0.2.17/0.4.3, syn 2.0.119/3.0.10 and
  windows-sys 0.52.0/0.61.2. Review reverse trees before trying to unify
  incompatible versions. No source or yank violation was reported.
- Every package declares license metadata. The [policy](../deny.toml)
  permits the detected expressions, including permissive alternatives for
  dual-licensed crates. Preserve notices and corresponding source obligations
  when distributing. Review agent-skill-installer 0.2.1 (LGPL-3.0-or-later)
  in the CLI, option-ext 0.2.0 (MPL-2.0) and the certificate data in
  webpki-root-certs 1.0.11 (CDLA-Permissive-2.0) before shipping.
  The policy flags new licenses for review. A policy pass alone does not
  establish redistribution clearance.

## Upstream Dependabot decisions

| Change | Evidence and decision |
| --- | --- |
| [150](https://github.com/metaneutrons/ugos-cli/pull/150) | Merged upstream. Keep Rust 1.100.1 over 1.99.1. Local build and tests use the newer compiler. Check the 1.98 floor independently because newer tooling can mask incompatible changes. |
| [149](https://github.com/metaneutrons/ugos-cli/pull/149) | Closed unmerged. The lock already has aes 0.9.4 and rpassword 7.5.5 with the proposal's checksums. Do not replay the old windows-sys rewrites. macOS tests cover the current graph, with no Windows runtime claim. |
| [138](https://github.com/metaneutrons/ugos-cli/pull/138) | Closed unmerged. CI pins taiki-e/install-action v2.90.11 and release pins sigstore/cosign-installer v4.1.4 by full SHA. The proposal would restore older v2.90.3 and v4.1.3. Retain current pins, validate workflow syntax and leave actual signing to release review. |

## CI, release and rollback

[CI](../.github/workflows/ci.yml) uses contents read and nonpersistent
checkout credentials. External actions use full SHAs. The quality job runs
the shared baseline and validates a checksum-pinned Lefthook 2.1.12.
The test matrix uses Ubuntu 24.04 on both architectures, macOS 15 Intel
and macOS 26 ARM64. The ARM64 image changed after repeated runner
acquisition timeouts on macOS 15. The same tests run on both Mac targets.
CI uses nextest 0.9.152, Linux certificate mocks and a 31% Linux line coverage floor via
cargo-llvm-cov 0.9.2. The minimum-version job selects the manifest floor
through RUSTUP_TOOLCHAIN because rustup default loses to the repository
file. Commit hygiene runs on PRs. The history scan uses the GitHub token
and optional Gitleaks license. Keep publishing secrets out of CI.

### Reproduce the coverage gates (#20)

Run from the repository root with Git history and the pinned tools on Linux
x86-64. For PRs start at GitHub’s synthetic merge commit. Set `BASE_SHA`
and `HEAD_SHA` to the target and source commits from the PR event. For a main baseline
use a clean main checkout and stop after the workspace command.

```sh
python3 -B -m unittest discover -s scripts/tests -p test_coverage.py
cargo llvm-cov --workspace --all-features --locked --fail-under-lines 31 \
  --json --summary-only --output-path workspace.json
(
  set -eu
  checker="$PWD/scripts/ci/changed_coverage.py"
  scratch="$(mktemp -d)"
  trap 'git worktree remove --force "$scratch/head"; rm -f "$scratch/changes.info" "$scratch/changes.txt" "$scratch/checker.py"; rmdir "$scratch"' EXIT
  if git cat-file -e "${BASE_SHA:?}:scripts/ci/changed_coverage.py" 2>/dev/null; then
    checker="$scratch/checker.py"
    git show "$BASE_SHA:scripts/ci/changed_coverage.py" > "$checker"
  fi
  git worktree add --detach "$scratch/head" "${HEAD_SHA:?}"
  test "$(git -C "$scratch/head" rev-parse HEAD)" = "$HEAD_SHA"
  (
    cd "$scratch/head"
    cargo llvm-cov --workspace --all-features --locked --lcov --no-default-ignore-filename-regex \
      --output-path "$scratch/changes.info"
    cargo llvm-cov report --locked --text --color never \
      --no-default-ignore-filename-regex --output-path "$scratch/changes.txt"
    python3 "$checker" "$scratch/changes.info" "$scratch/changes.txt" "${BASE_SHA:?}"
  )
)
```

A manual workflow run measures the workspace floor. Use the matching PR run
for the changed-line verdict and verify the reported PR-head commit.

CI saves `workspace.json` and `lines.tsv` (path, covered, total; final row
`TOTAL`) in `coverage-linux-x86_64`. Compare two clean runs at the same main
SHA before raising 31 to 47, then ratchet to 60, 75 and 90 as earned.
Require `100 * covered >= floor * total`, not a rounded display:
15,689/33,382 does not meet 47%. Never shrink the workspace denominator.

The second run collects fresh PR-head profiles without default filename filters so
changed Rust tests count too. The gate intersects new-side Git hunks since
the merge base with LCOV DA lines, using rename detection. An LLVM text view
from the same profiles verifies that omitted LCOV rows are truly non-executable.
Both reports must agree for every changed line, and every changed source file
must have a complete source view. CI uses the checker from the target commit
once it exists there. The initial checker PR uses its reviewed merge checkout. Both reports are
derived from the same profile and cross-check report completeness. The gate
assumes reviewed build and test code, with independent review required for
changes to the measurement or its policy.
The gate lists misses, passes 9/10 and fails 8/10. No executable changes is N/A.

The [first full-history run](https://github.com/scarver2/ugos-cli/actions/runs/51349841882)
flagged a generic API key in [historical TLS documentation](https://github.com/scarver2/ugos-cli/blob/246de018ed35ab9d347465f4929dab85ec5634cd/docs/api-tls.md#L47-L48).
The matched text names the rustls function `verify_tls13_signature_with_raw_key`.
Gitleaks 8.24.3 reproduced exactly one finding over 260 commits.
[The exception](../.gitleaksignore) matches that historical fingerprint only.
Future commits and the rest of the document remain in scope.

No hosted run was recorded for the starting SHA. For evidence on a specific
commit, dispatch **CI** on the reviewed branch, compare the run head and
quality log checkout to `git rev-parse HEAD`, then record the run URL and
conclusion on the PR. A PR merge ref can differ from the head. Check each
job, including skipped jobs. Local results do not prove hosted execution.

[Release Please](../.github/workflows/release-please.yml) has contents and
PR write access and mints an App token. Automatic release preparation is
restricted to the upstream repository. The [release workflow](../.github/workflows/release.yml)
also accepts manual tags. It defaults to contents read, with job-level
OIDC, attestation and contents writes, inherited secrets, channel App
tokens and AUR SSH credentials. Protect the release environment and review
tag provenance separately. Archives include CLI and MCP, excluding the
guard and owner tool. No release was exercised.

CI uses locked resolution. The existing release archive build can still
resolve a stale tag lockfile, while crates publication uses `--locked`.
This preserves recovery of existing staged tags. A branch fix cannot
change a tag's lockfile. Before creating a release tag, run
`cargo metadata --locked --format-version 1 > /dev/null` and the locked
baseline on the intended commit. If the lock is stale, correct it in a
reviewed PR first. For an old tag, compare its resolved graph to the
recorded build inputs before resuming. If they differ, stop promotion and
prepare a corrected version. Never move a published tag.

Release Please tracks the workspace version and three shared path versions.
A disposable 0.30.0 manifest simulation followed by
`cargo update --workspace --offline` changed only the five local versions.
This checks Cargo resolution independently of GitHub publication.

To roll back, revert the affected commit through a reviewed PR. Restore
manifest paths and Release Please mappings together. Verify the lock digest,
rerun the baseline and keep the fork release gate in place. Reverting the
manifest fix restores the five known deny failures. Avoid bypassing them.

## Debian reference boundary

UGREEN Group Limited's [Bookworm reference](https://github.com/ugreen-opensource/ugospro-debian12/tree/54affd67f2ae84585bf9cd9ac146e956a1cbddef)
is pinned at `54affd67f2ae84585bf9cd9ac146e956a1cbddef`.
The [manifest](https://github.com/ugreen-opensource/ugospro-debian12/blob/54affd67f2ae84585bf9cd9ac146e956a1cbddef/SOFTWARE_MANIFEST.csv)
lists libc6 2.36-9+deb12u13 and libgcc-s1 12.2.0-14+deb12u1 as Linux ABI
candidates, ca-certificates 20230311+deb12u1 for trust-store checks and
OpenSSH client/server 1:9.2p1-2+deb12u8 for transport qualification.
Check the actual target architecture, loader, trust paths, forced command,
identity, directory permissions and file locking independently before
qualifying any helper. Package names establish no running service or access.

Static review of [01_gen_rootfs.sh](https://github.com/ugreen-opensource/ugospro-debian12/blob/54affd67f2ae84585bf9cd9ac146e956a1cbddef/scripts/01_gen_rootfs.sh)
found the following limitations.

- It reads the first CSV column and skips row one, which contains 7zip.
  Package versions are unconstrained. The initial mirror and fallback
  use HTTP. The supplied HTTPS sources include moving update suites and
  the relative configuration path depends on the working directory.
  Require dated snapshots, verified archive signatures and pinned keyring
  provenance before treating these inputs as reproducible.
- The target is amd64. Copying an optional aarch64 emulator does not
  establish amd64 execution on ARM. Verify the target and emulator before
  any second stage.
- Host devices and virtual filesystems are bind-mounted. There is no
  failure cleanup trap. Earlier unmount errors are ignored before recursive
  cleanup. Require disposable isolation and verified reverse unmounts.
- Individual installation errors are collected while the script can still
  print success. Require a complete installed-version comparison and clean
  package state before accepting an image.

No code or packages were copied into this project. The README labels the
scripts MIT while the pinned [LICENSE](https://github.com/ugreen-opensource/ugospro-debian12/blob/54affd67f2ae84585bf9cd9ac146e956a1cbddef/LICENSE)
contains Apache-2.0. Resolve that discrepancy before reuse. Follow the
[README](https://github.com/ugreen-opensource/ugospro-debian12/blob/54affd67f2ae84585bf9cd9ac146e956a1cbddef/README.md)
and inspect each package's copyright file instead of relying on CSV labels.

No rootfs or Debian fixture was needed for the manifest and CI defects.
The Rust tests cover local behavior and mocked requests. Neither this
reference nor a Debian userspace test establishes live firmware contents,
proprietary API behavior, app permissions, VM manager behavior or hardware
compatibility.

—
Stan Carver II
Made in Texas 🤠
https://stancarver.com
