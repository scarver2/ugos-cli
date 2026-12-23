//! `ugos-grant`: the owner's side of short-lived guard grants.
//!
//! Run only by the owner, on a machine the owner controls. It makes the
//! owner's signing key, shows the owner exactly what a grant would allow,
//! and signs it only after the owner typed a confirmation. The guard never
//! runs this tool and never holds the key; see `docs/guard-grants.md`.
//!
//! Secrets stay out of the places that leak them: the key and any grant are
//! read from and written to files, never taken as arguments, so they do not
//! show up in `ps` or the shell history, and no file holding either is
//! written inside a Git working tree.

mod files;
mod time;

use std::io::{BufRead as _, IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::{ArgGroup, Parser, Subcommand};
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use ugos_guard::grant::{
    self, GRANT_VERSION, MAX_TTL_CEILING_SECS, PRIVATE_KEY_PREFIX, Revocations, Statement,
};
use ugos_guard::{CanonicalId, Request};

/// How many leading digest characters the owner types to confirm.
const CONFIRM_CHARS: usize = 12;

/// Largest request file read.
const MAX_REQUEST_BYTES: u64 = 64 * 1024;

#[derive(Parser)]
#[command(
    name = "ugos-grant",
    version,
    about = "Owner-only: make keys for and mint short-lived ugos-guard grants",
    long_about = "Owner-only: make keys for and mint short-lived ugos-guard grants.\n\n\
        Run this on a machine the owner controls, never on the guard host or by an \
        automated worker. A requester may prepare the request file and report the \
        result, but only the owner reviews and signs."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Make a new signing key. Writes the private key to a new 0600 file and
    /// prints only the public key and its id.
    Keygen {
        /// Where to write the private key. Must not exist yet and must not be
        /// inside a Git working tree.
        #[arg(long)]
        out: PathBuf,
    },
    /// Print the public key and id of an existing signing key.
    PublicKey {
        /// The private key file.
        #[arg(long)]
        key: PathBuf,
    },
    /// Show a request, ask the owner to confirm it, and sign a grant for it.
    Mint {
        /// The request JSON the grant is for, exactly as it will be sent.
        #[arg(long)]
        request: PathBuf,
        /// The principal that will present the grant, as the guard names it.
        #[arg(long)]
        principal: String,
        /// Creation request ID from the trusted managed resource record.
        #[arg(long)]
        created_by_request: String,
        /// How long the grant lives from the moment of confirmation, such as
        /// `90s`, `10m` or `1h`.
        #[arg(long)]
        ttl: String,
        /// The owner's private key file.
        #[arg(long)]
        key: PathBuf,
        /// The longest TTL this run will sign. The guard enforces its own
        /// maximum regardless.
        #[arg(long, default_value = "15m")]
        max_ttl: String,
        /// Confirm without a terminal by giving the full approval digest the
        /// owner reviewed. Required when stdin is not a terminal.
        #[arg(long, value_name = "DIGEST")]
        yes_i_reviewed: Option<String>,
        /// Write the grant to this new 0600 file outside Git.
        #[arg(long)]
        out: PathBuf,
    },
    /// Add a nonce or a key id to a revocation list for the guard operator to
    /// install.
    #[command(group(ArgGroup::new("what").required(true).args(["nonce", "key_id", "grant"])))]
    Revoke {
        /// The revocation list to create or extend.
        #[arg(long)]
        list: PathBuf,
        /// Revoke one grant by its nonce.
        #[arg(long)]
        nonce: Option<String>,
        /// Revoke every grant a key signed, by the key's id.
        #[arg(long)]
        key_id: Option<String>,
        /// Revoke the grant stored in this file.
        #[arg(long)]
        grant: Option<PathBuf>,
    },
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Keygen { out } => keygen(&out),
        Command::PublicKey { key } => {
            let pair = load_key(&key)?;
            print_public(&pair)
        }
        Command::Mint {
            request,
            principal,
            created_by_request,
            ttl,
            key,
            max_ttl,
            yes_i_reviewed,
            out,
        } => mint(&MintArgs {
            request: &request,
            principal: &principal,
            created_by_request: &created_by_request,
            ttl: &ttl,
            key: &key,
            max_ttl: &max_ttl,
            yes_i_reviewed: yes_i_reviewed.as_deref(),
            out: &out,
        }),
        Command::Revoke {
            list,
            nonce,
            key_id,
            grant,
        } => revoke(&list, nonce, key_id, grant.as_deref()),
    }
}

fn keygen(out: &Path) -> Result<()> {
    files::refuse_in_git_tree(out)?;
    let rng = SystemRandom::new();
    let doc = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| anyhow::anyhow!("the system random source failed"))?;
    let text = format!(
        "{PRIVATE_KEY_PREFIX}{}\n",
        URL_SAFE_NO_PAD.encode(doc.as_ref())
    );
    files::write_secret(out, text.as_bytes())?;
    let pair = Ed25519KeyPair::from_pkcs8(doc.as_ref())
        .map_err(|_| anyhow::anyhow!("the new key did not load"))?;
    let mut err = std::io::stderr().lock();
    writeln!(
        err,
        "Private key written to {} (mode 0600). Keep it on this machine; never copy it \
         to the guard host, a worker, a prompt or a repository.",
        out.display()
    )?;
    print_public(&pair)
}

fn print_public(pair: &Ed25519KeyPair) -> Result<()> {
    let public = pair.public_key().as_ref();
    let key = URL_SAFE_NO_PAD.encode(public);
    let snippet = serde_json::json!({
        "trusted_keys": [{"label": "owner-key", "public_key": key}],
    });
    let mut out = std::io::stdout().lock();
    writeln!(out, "key_id:     {}", grant::key_id(public))?;
    writeln!(out, "public_key: {key}")?;
    writeln!(out, "guard configuration (public key only):")?;
    writeln!(out, "{}", serde_json::to_string_pretty(&snippet)?)?;
    Ok(())
}

fn load_key(path: &Path) -> Result<Ed25519KeyPair> {
    let text = files::read_secret(path)?;
    let encoded = text
        .trim()
        .strip_prefix(PRIVATE_KEY_PREFIX.trim_end())
        .map(str::trim)
        .context("not a ugos-grant key file")?;
    let der = URL_SAFE_NO_PAD
        .decode(encoded)
        .context("the key file is damaged")?;
    Ed25519KeyPair::from_pkcs8(&der).map_err(|_| anyhow::anyhow!("the key file is damaged"))
}

struct MintArgs<'a> {
    request: &'a Path,
    principal: &'a str,
    ttl: &'a str,
    key: &'a Path,
    max_ttl: &'a str,
    yes_i_reviewed: Option<&'a str>,
    out: &'a Path,
    created_by_request: &'a str,
}

/// How the owner's confirmation is to be obtained.
#[derive(Debug, PartialEq, Eq)]
enum Confirm {
    /// The digest given on the command line matches.
    Given,
    /// Ask at the terminal.
    Prompt,
}

fn confirmation(given: Option<&str>, digest: &str, interactive: bool) -> Result<Confirm> {
    match given {
        Some(d) if d.trim() == digest => Ok(Confirm::Given),
        Some(_) => bail!("--yes-i-reviewed does not match the approval digest; nothing signed"),
        None if interactive => Ok(Confirm::Prompt),
        None => bail!(
            "stdin is not a terminal; review the summary and pass --yes-i-reviewed <digest> \
             to confirm, or run this at a terminal"
        ),
    }
}

fn mint(args: &MintArgs<'_>) -> Result<()> {
    let max_ttl = time::parse_duration(args.max_ttl).context("--max-ttl")?;
    if max_ttl > MAX_TTL_CEILING_SECS {
        bail!("--max-ttl may be at most {MAX_TTL_CEILING_SECS} seconds");
    }
    let ttl = time::parse_duration(args.ttl).context("--ttl")?;
    if ttl > max_ttl {
        bail!("--ttl of {ttl} s exceeds the maximum of {max_ttl} s");
    }
    let principal = CanonicalId::parse(args.principal).map_err(|r| anyhow::anyhow!("{r}"))?;
    files::refuse_in_git_tree(args.out)?;
    let created_by_request =
        CanonicalId::parse(args.created_by_request).map_err(|r| anyhow::anyhow!("{r}"))?;
    let pair = load_key(args.key)?;
    let text = files::read_limited(args.request, MAX_REQUEST_BYTES)?;
    let request = Request::from_json(&text).map_err(|r| anyhow::anyhow!("{r}"))?;
    if request.grant.is_some() {
        bail!("the request already carries a grant; remove the `grant` field and try again");
    }
    let digest = grant::request_digest(&request).map_err(|r| anyhow::anyhow!("{r}"))?;
    let canonical = grant::canonical_request(&request).map_err(|r| anyhow::anyhow!("{r}"))?;
    let public = pair.public_key().as_ref();
    let key_id = grant::key_id(public);
    let approval = grant::approval_digest(&digest, &created_by_request, &principal, ttl, &key_id);

    let mut err = std::io::stderr().lock();
    writeln!(err, "This grant would allow exactly one request:")?;
    writeln!(err, "  principal  {principal}")?;
    writeln!(err, "  action     {}", request.op.name())?;
    writeln!(err, "  resource   {}", request.resource)?;
    writeln!(err, "  request id {}", request.request_id)?;
    writeln!(err, "  request    {}", String::from_utf8_lossy(&canonical))?;
    writeln!(err, "  created by {created_by_request}")?;
    writeln!(err, "  request digest {digest}")?;
    writeln!(err, "  approval digest {approval}")?;
    writeln!(err, "  lifetime   {ttl} s from confirmation")?;
    writeln!(err, "  signed by  key {key_id}")?;

    match confirmation(
        args.yes_i_reviewed,
        &approval,
        std::io::stdin().is_terminal(),
    )? {
        Confirm::Given => {}
        Confirm::Prompt => {
            let expected = &approval[..CONFIRM_CHARS];
            write!(
                err,
                "Type the first {CONFIRM_CHARS} characters of the approval digest to sign, \
                 anything else to cancel: "
            )?;
            err.flush()?;
            let mut line = String::new();
            let _ = std::io::stdin().lock().read_line(&mut line)?;
            if line.trim() != expected {
                bail!("not confirmed; nothing signed");
            }
        }
    }

    let now = time::now()?;
    let mut nonce = [0_u8; 16];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| anyhow::anyhow!("the system random source failed"))?;
    let statement = Statement {
        v: GRANT_VERSION,
        key_id: key_id.clone(),
        principal,
        action: request.op.name().to_owned(),
        resource: request.resource.to_string(),
        created_by_request,
        request_sha256: digest,
        not_before: now,
        expires: now + ttl,
        nonce: hex::encode(nonce),
    };
    let token = sign(&pair, &statement)?;

    writeln!(
        err,
        "Signed. Valid {} to {}. nonce {}",
        time::utc(statement.not_before),
        time::utc(statement.expires),
        statement.nonce
    )?;
    writeln!(
        err,
        "To revoke: ugos-grant revoke --list <revocation file> --nonce {}",
        statement.nonce
    )?;
    files::write_secret(args.out, format!("{token}\n").as_bytes())?;
    writeln!(err, "Grant written to {} (mode 0600).", args.out.display())?;
    Ok(())
}

fn sign(pair: &Ed25519KeyPair, statement: &Statement) -> Result<String> {
    let body = serde_json::to_vec(statement)?;
    let signature = pair.sign(&grant::signing_input(&body));
    Ok(grant::encode(&body, signature.as_ref()))
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn revoke(
    list: &Path,
    nonce: Option<String>,
    key_id: Option<String>,
    grant_file: Option<&Path>,
) -> Result<()> {
    let _lock = files::lock_list(list).context("locking the revocation list")?;
    let mut revocations = match Revocations::load(list) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Revocations::default(),
        Err(e) => return Err(e).context("reading the revocation list"),
    };
    let nonce = match grant_file {
        Some(path) => {
            let token = files::read_secret(path)?;
            Some(
                grant::decode(token.trim())
                    .map_err(|r| anyhow::anyhow!("{r}"))?
                    .statement
                    .nonce,
            )
        }
        None => nonce,
    };
    let mut err = std::io::stderr().lock();
    if let Some(n) = nonce {
        if !is_hex(&n, 32) {
            bail!("a nonce is 32 lowercase hex digits");
        }
        writeln!(err, "Revoking grant nonce {n}")?;
        let _ = revocations.revoked_nonces.insert(n);
    }
    if let Some(k) = key_id {
        if !is_hex(&k, 32) {
            bail!("a key id is 32 lowercase hex digits");
        }
        writeln!(err, "Revoking every grant signed by key {k}")?;
        let _ = revocations.revoked_key_ids.insert(k);
    }
    revocations
        .save(list)
        .context("writing the revocation list")?;
    writeln!(
        err,
        "Wrote {}. It takes effect once the operator installs it as the guard's \
         revocation_file.",
        list.display()
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use ugos_guard::executor::GrantVerifier as _;
    use ugos_guard::grant::{Ed25519Grants, GrantConfig, TrustedKey};

    #[test]
    fn concurrent_revocations_preserve_both_entries() {
        let dir = std::env::temp_dir().join(format!("ugos-revocations-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let list = dir.join("list.json");
        std::thread::scope(|scope| {
            for digit in ["1", "2"] {
                let path = &list;
                let _ =
                    scope.spawn(move || revoke(path, Some(digit.repeat(32)), None, None).unwrap());
            }
        });
        let saved = Revocations::load(&list).unwrap();
        assert_eq!(saved.revoked_nonces.len(), 2);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn mint_requires_an_output_file() {
        assert!(
            Cli::try_parse_from([
                "ugos-grant",
                "mint",
                "--request",
                "req.json",
                "--principal",
                "owner",
                "--key",
                "owner.key",
                "--ttl",
                "10m",
                "--created-by-request",
                "r-0"
            ])
            .is_err()
        );
    }

    #[test]
    fn confirmation_requires_every_reviewed_input_to_match() {
        let generation = CanonicalId::parse("r-0").unwrap();
        let other = CanonicalId::parse("r-1").unwrap();
        let owner = CanonicalId::parse("owner").unwrap();
        let worker = CanonicalId::parse("worker").unwrap();
        let first = grant::approval_digest("digest", &generation, &owner, 60, "key-a");
        for changed in [
            grant::approval_digest("edited", &generation, &owner, 60, "key-a"),
            grant::approval_digest("digest", &other, &owner, 60, "key-a"),
            grant::approval_digest("digest", &generation, &worker, 60, "key-a"),
            grant::approval_digest("digest", &generation, &owner, 600, "key-a"),
            grant::approval_digest("digest", &generation, &owner, 60, "key-b"),
        ] {
            assert!(confirmation(Some(&first), &changed, false).is_err());
        }
    }

    #[test]
    fn confirmation_needs_a_terminal_or_the_exact_digest() {
        let d = "ab".repeat(32);
        assert_eq!(confirmation(None, &d, true).unwrap(), Confirm::Prompt);
        assert!(confirmation(None, &d, false).is_err());
        assert_eq!(confirmation(Some(&d), &d, false).unwrap(), Confirm::Given);
        assert!(confirmation(Some(&d[..12]), &d, false).is_err());
        assert!(confirmation(Some("wrong"), &d, true).is_err());
    }

    #[test]
    fn a_minted_grant_verifies_at_the_guard() {
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
        let request = Request::from_json(
            r#"{"schema":1,"request_id":"r-1","resource":{"kind":"vm","id":"vm-a"},
                "op":{"action":"vm.retire"}}"#,
        )
        .unwrap();
        let statement = Statement {
            v: GRANT_VERSION,
            key_id: grant::key_id(pair.public_key().as_ref()),
            principal: CanonicalId::parse("owner").unwrap(),
            action: "vm.retire".into(),
            resource: "vm:vm-a".into(),
            created_by_request: CanonicalId::parse("r-0").unwrap(),
            request_sha256: grant::request_digest(&request).unwrap(),
            not_before: 1000,
            expires: 1600,
            nonce: "00".repeat(16),
        };
        let token = sign(&pair, &statement).unwrap();
        let dir = std::env::temp_dir().join(format!("ugos-grant-mint-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let config = GrantConfig {
            trusted_keys: vec![TrustedKey {
                label: "t".into(),
                public_key: URL_SAFE_NO_PAD.encode(pair.public_key().as_ref()),
            }],
            max_ttl_secs: 900,
            clock_skew_secs: 30,
            revocation_file: None,
        };
        std::fs::create_dir(&dir).unwrap();
        grant::NonceStore::new(dir.join("n.json"))
            .initialize()
            .unwrap();
        let mut guard = Ed25519Grants::new(&config, dir.join("n.json")).unwrap();
        assert!(guard.verify(&token, &request, "owner", "r-0", 1100).is_ok());
        assert!(
            guard
                .verify(&token, &request, "owner", "r-0", 1101)
                .is_err()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
