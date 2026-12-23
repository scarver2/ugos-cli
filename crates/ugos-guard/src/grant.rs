//! Short-lived owner grants: the format, and the guard's side of checking one.
//!
//! An administrator acting on a resource another principal owns needs more
//! than its role: it needs the owner's signed say-so for exactly that request.
//! A grant is that say-so. It names one principal, one action, one resource and
//! the SHA-256 of the whole request it covers, is valid for minutes, and can be
//! used once.
//!
//! The guard only ever verifies. It is configured with the owner's public keys
//! and holds no private key, and this crate has no code that signs. Grants are
//! minted by the separate `ugos-grant` tool, which the owner runs on a machine
//! the owner controls. See `docs/guard-grants.md`.
//!
//! # Wire format
//!
//! A grant is one line of ASCII:
//!
//! ```text
//! ugrant1.<base64url(statement)>.<base64url(signature)>
//! ```
//!
//! base64url is RFC 4648 section 5 without padding. `statement` is the UTF-8
//! JSON of a [`Statement`], exactly as the owner's tool wrote it; the guard
//! verifies those bytes and never re-serialises them. `signature` is the
//! 64-byte Ed25519 signature over [`SIGNING_CONTEXT`] followed by the
//! statement bytes, so a signature made for anything else cannot pass as a
//! grant.
//!
//! # The request digest
//!
//! [`request_digest`] is the lowercase hex SHA-256 of [`canonical_request`]:
//! the parsed request with `grant` removed, written as JSON with object keys
//! sorted by their UTF-8 bytes, no whitespace, integers only, and strings
//! escaped as `serde_json` escapes them (`\"`, `\\`, `\b`, `\f`, `\n`, `\r`,
//! `\t`, other control characters as `\u00XX`, everything else as literal
//! UTF-8). That is RFC 8785 restricted to integers. Because it is computed
//! from the parsed request, whitespace and key order in what the client sent
//! do not matter, while any change to a value does.

mod store;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

pub use store::{NonceStore, Revocations};

use crate::executor::GrantVerifier;
use crate::id::CanonicalId;
use crate::refusal::{Refusal, RefusalCode};
use crate::request::Request;

/// The statement version this guard reads.
pub const GRANT_VERSION: u32 = 1;

/// The prefix of every grant token.
pub const TOKEN_PREFIX: &str = "ugrant1.";

/// Bytes signed in front of the statement, separating grant signatures from
/// any other use of the same key.
pub const SIGNING_CONTEXT: &[u8] = b"ugos-guard grant v1\n";

/// Longest token the guard will look at.
pub const MAX_TOKEN_LEN: usize = 4096;

/// The default longest lifetime of a grant, in seconds.
pub const DEFAULT_MAX_TTL_SECS: u64 = 900;

/// No configuration may allow grants that live longer than this.
pub const MAX_TTL_CEILING_SECS: u64 = 3600;

/// The default clock difference tolerated between owner device and guard.
pub const DEFAULT_CLOCK_SKEW_SECS: u64 = 30;

/// No configuration may tolerate more clock difference than this.
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;

/// The prefix of a private key file written by `ugos-grant keygen`. A
/// public-key setting starting with it is a private key in the wrong place.
pub const PRIVATE_KEY_PREFIX: &str = "ugos-grant-key-v1 ";

/// What the owner signs.
///
/// Every field is checked against the request it arrives with; none is taken
/// on trust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    /// Must equal [`GRANT_VERSION`].
    pub v: u32,
    /// [`key_id`] of the public key that verifies the signature.
    pub key_id: String,
    /// The only principal that may present the grant.
    pub principal: CanonicalId,
    /// The action's wire name, such as `vm.retire`.
    pub action: String,
    /// The resource as `kind:id`.
    pub resource: String,
    /// Unique creation request from the locked ownership record.
    pub created_by_request: CanonicalId,
    /// [`request_digest`] of the one request covered.
    pub request_sha256: String,
    /// Not valid before this, in seconds since the Unix epoch.
    pub not_before: u64,
    /// Not valid after this, in seconds since the Unix epoch.
    pub expires: u64,
    /// 128 random bits as 32 lowercase hex digits; usable once.
    pub nonce: String,
}

/// What a verified grant was, for the receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantUse {
    /// The owner key that signed it.
    pub key_id: String,
    /// Its nonce, now spent.
    pub nonce: String,
    /// Its window.
    pub not_before: u64,
    /// Its expiry.
    pub expires: u64,
}

/// Whether the guard accepted a presented grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantDecision {
    /// Verified and spent.
    Accepted,
    /// Did not verify; the refusal on the same receipt says why.
    Refused,
}

/// The grant decision as it appears on a receipt.
///
/// It holds the SHA-256 of the token so a receipt can be matched to the grant
/// the owner issued, but never the token itself, and nothing about any key
/// beyond its public id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRecord {
    /// Accepted or refused.
    pub decision: GrantDecision,
    /// Lowercase hex SHA-256 of the token as presented.
    pub token_sha256: String,
    /// What the grant was, when it verified.
    #[serde(default, skip_serializing_if = "Option::is_none", flatten)]
    pub used: Option<GrantUse>,
}

impl GrantRecord {
    /// The record for `token` and the verifier's verdict.
    #[must_use]
    pub fn new(token: &str, verdict: Option<GrantUse>) -> Self {
        Self {
            decision: if verdict.is_some() {
                GrantDecision::Accepted
            } else {
                GrantDecision::Refused
            },
            token_sha256: sha256_hex(token.as_bytes()),
            used: verdict,
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn refuse(message: &str) -> Refusal {
    Refusal::new(RefusalCode::GrantRequired, message)
}

/// The public id of an Ed25519 public key: the first 16 bytes of its SHA-256
/// as lowercase hex.
#[must_use]
pub fn key_id(public_key: &[u8]) -> String {
    hex::encode(&Sha256::digest(public_key)[..16])
}

/// The request as the bytes a grant's digest covers. See the module docs.
///
/// # Errors
///
/// Refuses with [`RefusalCode::InvalidRequest`] if the request holds a
/// non-integer number, which no current action does.
pub fn canonical_request(request: &Request) -> Result<Vec<u8>, Refusal> {
    let mut bare = request.clone();
    bare.grant = None;
    let value = serde_json::to_value(&bare)
        .map_err(|e| Refusal::new(RefusalCode::InvalidRequest, e.to_string()))?;
    let mut out = String::new();
    write_canonical(&value, &mut out)?;
    Ok(out.into_bytes())
}

/// Lowercase hex SHA-256 of [`canonical_request`].
///
/// # Errors
///
/// As [`canonical_request`].
pub fn request_digest(request: &Request) -> Result<String, Refusal> {
    canonical_request(request).map(|bytes| sha256_hex(&bytes))
}

/// Bind the reviewed request and every owner-selected signing input.
/// IDs are canonical, digests and key IDs are hex, and TTL is in seconds.
/// None of these fields can contain the newline separator.
#[must_use]
pub fn approval_digest(
    request_digest: &str,
    generation: &CanonicalId,
    principal: &CanonicalId,
    ttl_secs: u64,
    key_id: &str,
) -> String {
    let reviewed = format!(
        "ugos-approval-v2\n{request_digest}\n{generation}\n{principal}\n{ttl_secs}\n{key_id}"
    );
    sha256_hex(reviewed.as_bytes())
}

fn write_canonical(value: &Value, out: &mut String) -> Result<(), Refusal> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if !(n.is_u64() || n.is_i64()) {
                return Err(Refusal::new(
                    RefusalCode::InvalidRequest,
                    "a request covered by a grant may hold only integer numbers",
                ));
            }
            let _ = write!(out, "{n}");
        }
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_canonical(&map[key.as_str()], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_string(s: &str, out: &mut String) {
    // serde_json's escaping is the RFC 8785 escaping; a String never fails.
    out.push_str(&serde_json::to_string(s).unwrap_or_default());
}

/// The bytes an owner key signs for `statement_json`.
#[must_use]
pub fn signing_input(statement_json: &[u8]) -> Vec<u8> {
    let mut input = SIGNING_CONTEXT.to_vec();
    input.extend_from_slice(statement_json);
    input
}

/// Put a statement and its signature together as a token.
#[must_use]
pub fn encode(statement_json: &[u8], signature: &[u8]) -> String {
    format!(
        "{TOKEN_PREFIX}{}.{}",
        URL_SAFE_NO_PAD.encode(statement_json),
        URL_SAFE_NO_PAD.encode(signature)
    )
}

/// A token taken apart but not yet verified.
#[derive(Debug, Clone)]
pub struct Decoded {
    /// The statement bytes the signature covers.
    pub statement_json: Vec<u8>,
    /// The statement they parse to. Not to be trusted before verification.
    pub statement: Statement,
    /// The signature.
    pub signature: Vec<u8>,
}

/// Take `token` apart.
///
/// # Errors
///
/// Refuses with [`RefusalCode::GrantRequired`] for anything that is not a
/// well-formed token. The token is never echoed.
pub fn decode(token: &str) -> Result<Decoded, Refusal> {
    let malformed = || refuse("the grant is malformed");
    if token.len() > MAX_TOKEN_LEN {
        return Err(malformed());
    }
    let rest = token.strip_prefix(TOKEN_PREFIX).ok_or_else(malformed)?;
    let (body, sig) = rest.split_once('.').ok_or_else(malformed)?;
    if sig.contains('.') {
        return Err(malformed());
    }
    let statement_json = URL_SAFE_NO_PAD.decode(body).map_err(|_| malformed())?;
    let signature = URL_SAFE_NO_PAD.decode(sig).map_err(|_| malformed())?;
    if signature.len() != 64 {
        return Err(malformed());
    }
    let statement: Statement = serde_json::from_slice(&statement_json).map_err(|_| malformed())?;
    Ok(Decoded {
        statement_json,
        statement,
        signature,
    })
}

/// One owner public key the guard trusts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKey {
    /// A name for people, such as `owner-laptop`. Not checked.
    pub label: String,
    /// The 32-byte Ed25519 public key, base64url without padding, as
    /// `ugos-grant keygen` prints it.
    pub public_key: String,
}

/// The grant section of the guard's operator configuration.
///
/// It holds public keys only. A private key found here is refused, so a
/// misplaced key is noticed rather than used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantConfig {
    /// The owner keys whose grants are accepted. Empty accepts none.
    pub trusted_keys: Vec<TrustedKey>,
    /// Longest `expires - not_before` accepted, at most
    /// [`MAX_TTL_CEILING_SECS`].
    #[serde(default = "default_max_ttl")]
    pub max_ttl_secs: u64,
    /// Clock difference tolerated at either end of the window, at most
    /// [`MAX_CLOCK_SKEW_SECS`].
    #[serde(default = "default_skew")]
    pub clock_skew_secs: u64,
    /// The operator's revocation list, re-read for every grant. When set and
    /// missing or unreadable, every grant is refused.
    #[serde(default)]
    pub revocation_file: Option<PathBuf>,
}

const fn default_max_ttl() -> u64 {
    DEFAULT_MAX_TTL_SECS
}

const fn default_skew() -> u64 {
    DEFAULT_CLOCK_SKEW_SECS
}

/// Why a grant configuration was not accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("grant configuration: {0}")]
pub struct GrantConfigError(pub String);

/// The guard's grant verifier: Ed25519 signatures from configured owner keys,
/// single-use nonces and an operator revocation list.
#[derive(Debug)]
pub struct Ed25519Grants {
    keys: BTreeMap<String, Vec<u8>>,
    max_ttl: u64,
    skew: u64,
    revocations: Option<PathBuf>,
    nonces: NonceStore,
}

impl Ed25519Grants {
    /// A verifier for `config`, spending nonces in the store at `nonce_file`,
    /// which belongs in the guard's own state directory.
    ///
    /// # Errors
    ///
    /// Refuses a public key that does not decode to 32 bytes, a private key,
    /// the same key twice, and limits above their ceilings.
    pub fn new(
        config: &GrantConfig,
        nonce_file: impl Into<PathBuf>,
    ) -> Result<Self, GrantConfigError> {
        let err = |m: String| GrantConfigError(m);
        if config.max_ttl_secs == 0 || config.max_ttl_secs > MAX_TTL_CEILING_SECS {
            return Err(err(format!(
                "max_ttl_secs must be between 1 and {MAX_TTL_CEILING_SECS}"
            )));
        }
        if config.clock_skew_secs > MAX_CLOCK_SKEW_SECS {
            return Err(err(format!(
                "clock_skew_secs must be at most {MAX_CLOCK_SKEW_SECS}"
            )));
        }
        let mut keys = BTreeMap::new();
        for key in &config.trusted_keys {
            if key.public_key.trim_start().starts_with(PRIVATE_KEY_PREFIX) {
                return Err(err(format!(
                    "trusted key {:?} is a private key; remove it from this host and \
                     install only the public key",
                    key.label
                )));
            }
            let raw = URL_SAFE_NO_PAD
                .decode(key.public_key.trim())
                .ok()
                .filter(|raw| raw.len() == 32)
                .ok_or_else(|| {
                    err(format!(
                        "trusted key {:?} is not a base64url Ed25519 public key",
                        key.label
                    ))
                })?;
            if keys.insert(key_id(&raw), raw).is_some() {
                return Err(err(format!("trusted key {:?} is listed twice", key.label)));
            }
        }
        Ok(Self {
            keys,
            max_ttl: config.max_ttl_secs,
            skew: config.clock_skew_secs,
            revocations: config.revocation_file.clone(),
            nonces: NonceStore::new(nonce_file),
        })
    }

    /// The ids of the trusted keys.
    #[must_use]
    pub fn key_ids(&self) -> BTreeSet<&str> {
        self.keys.keys().map(String::as_str).collect()
    }

    fn revocations(&self) -> Result<Revocations, Refusal> {
        self.revocations.as_ref().map_or_else(
            || Ok(Revocations::default()),
            |path| {
                Revocations::load(path).map_err(|_| {
                    refuse("the revocation list could not be read, so no grant is accepted")
                })
            },
        )
    }

    fn check(
        &self,
        token: &str,
        request: &Request,
        principal: &str,
        now: u64,
    ) -> Result<Statement, Refusal> {
        if token.is_empty() {
            return Err(refuse("no grant was presented"));
        }
        let decoded = decode(token)?;
        let s = decoded.statement;
        if s.v != GRANT_VERSION {
            return Err(refuse("the grant version is not supported"));
        }
        let key = self
            .keys
            .get(&s.key_id)
            .ok_or_else(|| refuse("the grant is not signed by a trusted owner key"))?;
        UnparsedPublicKey::new(&ED25519, key)
            .verify(&signing_input(&decoded.statement_json), &decoded.signature)
            .map_err(|_| refuse("the grant signature does not verify"))?;

        let revoked = self.revocations()?;
        self.nonces.observe(&revoked)?;
        if revoked.revoked_key_ids.contains(&s.key_id) {
            return Err(refuse("the key that signed the grant is revoked"));
        }
        if revoked.revoked_nonces.contains(&s.nonce) {
            return Err(refuse("the grant is revoked"));
        }

        if s.principal.as_str() != principal {
            return Err(refuse("the grant was issued to another principal"));
        }
        if s.action != request.op.name() {
            return Err(refuse("the grant does not cover this action"));
        }
        if s.resource != request.resource.to_string() {
            return Err(refuse("the grant does not cover this resource"));
        }
        if s.request_sha256 != request_digest(request)? {
            return Err(refuse(
                "the grant covers a different request (digest mismatch)",
            ));
        }

        if s.expires <= s.not_before {
            return Err(refuse("the grant's window is empty"));
        }
        if s.expires - s.not_before > self.max_ttl {
            return Err(refuse("the grant lives longer than the configured maximum"));
        }
        if now.saturating_add(self.skew) < s.not_before {
            return Err(refuse("the grant is not valid yet"));
        }
        if now > s.expires.saturating_add(self.skew) {
            return Err(refuse("the grant has expired"));
        }
        if s.nonce.len() != 32
            || !s
                .nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(refuse("the grant is malformed"));
        }
        Ok(s)
    }
}

impl GrantVerifier for Ed25519Grants {
    fn verify(
        &mut self,
        grant: &str,
        request: &Request,
        principal: &str,
        generation: &str,
        now: u64,
    ) -> Result<GrantUse, Refusal> {
        let s = self.check(grant, request, principal, now)?;
        if s.created_by_request.as_str() != generation {
            return Err(refuse("the resource generation has changed"));
        }
        // Spent on disk before success is reported: a crash after this line
        // can lose the action, never allow the grant a second time.
        self.nonces.spend(
            &s.nonce,
            request.request_id.as_str(),
            s.expires.saturating_add(MAX_CLOCK_SKEW_SECS),
            now,
        )?;
        Ok(GrantUse {
            key_id: s.key_id,
            nonce: s.nonce,
            not_before: s.not_before,
            expires: s.expires,
        })
    }
}
