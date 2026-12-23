//! Who is asking, as the transport established it, and which NAS account the
//! guard itself acts as.
//!
//! # Where the caller's identity comes from
//!
//! The guard never learns who is asking from the request. It learns it from
//! the transport that started it, and only from the part of the transport the
//! operator wrote:
//!
//! - For an SSH forced command the operator puts one line per key into the
//!   guard account's `authorized_keys`, for example
//!   `restrict,command="ugos-guard --config <file> --identity worker-1" ssh-ed25519 ...`.
//!   sshd runs exactly that command for that key, whatever the client typed,
//!   so the `--identity` argument is the operator's statement of which key
//!   connected. The guard binary reads it from its own command line.
//! - `SSH_ORIGINAL_COMMAND` holds what the *client* typed. It is never an
//!   identity source, and neither are `USER`, `LOGNAME`, a field of the
//!   request body or anything else the client can set.
//!
//! That argument is a [`TransportIdentity`]. The operator's [`IdentityMap`]
//! turns it into a [`Principal`]. An identity the map does not name is
//! refused; there is no default, no wildcard and no fallback principal.
//!
//! # Which NAS account the guard acts as
//!
//! UGOS knows accounts, not principals: an account is `admin` or `users`,
//! with per-share read and write rights on top. It has no notion of who owns a
//! VM or a Compose project. The guard therefore signs in as one account the
//! operator made for it. [`NasAccountExpectation::check`] is a helper for
//! checking the signed-in session. The serving process must call it before
//! relying on the account. Per-resource decisions remain local.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::id::CanonicalId;
use crate::refusal::{Refusal, RefusalCode};

/// A principal's stable name, such as `worker-1`.
pub type PrincipalId = CanonicalId;

/// What a principal may do, from least to most.
///
/// Roles are additive sets of actions defined in [`crate::policy`]; a higher
/// role does not silently imply ownership of anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Reads inventory, telemetry and diagnostics. Changes nothing.
    Observer,
    /// Creates, runs and retires its own disposable resources.
    DevOperator,
    /// Manages resources it owns, including snapshots and reverts.
    ResourceManager,
    /// The owner's role, held by at most one principal. Still bound by the
    /// protected list; its actions on resources it does not own need a
    /// short-lived grant.
    Administrator,
}

/// An authenticated caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Principal {
    /// The stable name.
    pub id: PrincipalId,
    /// The roles held.
    pub roles: BTreeSet<Role>,
}

impl Principal {
    /// Whether the principal holds `role`.
    #[must_use]
    pub fn has(&self, role: Role) -> bool {
        self.roles.contains(&role)
    }
}

impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id.as_str())
    }
}

/// Names refused as identities and principal ids, in any case.
///
/// They read like "anyone": a map entry under one of them would look like a
/// catch-all to a reader, even though lookup is exact.
pub const RESERVED_NAMES: &[&str] = &[
    "all",
    "any",
    "anonymous",
    "default",
    "everyone",
    "guest",
    "nobody",
    "none",
    "null",
    "root",
    "unknown",
];

fn reserved(name: &str) -> bool {
    RESERVED_NAMES.iter().any(|r| r.eq_ignore_ascii_case(name))
}

/// The identity a transport vouched for, before it is mapped to a principal.
///
/// For an SSH forced command this is the argument the operator wrote into
/// `authorized_keys` for that key, never something the client typed (see the
/// module documentation). It follows the [`CanonicalId`] rules, so it cannot
/// carry a path, a glob, whitespace or a look-alike character.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TransportIdentity(pub String);

impl TransportIdentity {
    /// Check `raw` and wrap it.
    ///
    /// # Errors
    ///
    /// Refuses with [`RefusalCode::UnknownPrincipal`] for text that breaks the
    /// [`CanonicalId`] rules or is a [reserved name](RESERVED_NAMES).
    pub fn parse(raw: &str) -> Result<Self, Refusal> {
        check_identity(raw).map_err(|why| {
            Refusal::new(
                RefusalCode::UnknownPrincipal,
                format!("the transport identity {why}"),
            )
        })?;
        Ok(Self(raw.to_owned()))
    }
}

/// Why `raw` is not a usable identity, or nothing.
fn check_identity(raw: &str) -> Result<(), String> {
    let _ = CanonicalId::parse(raw).map_err(|r| r.message.replacen("identifier ", "", 1))?;
    if reserved(raw) {
        return Err("is a reserved name".to_owned());
    }
    Ok(())
}

/// Why an identity map was not loaded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("identity map refused: {0}")]
pub struct IdentityMapError(pub String);

/// Operator-owned mapping from transport identities to principals.
///
/// Loaded with [`IdentityMap::from_json`] (or through serde, which applies
/// the same checks), the map refuses:
///
/// - an identity that breaks the [`CanonicalId`] rules or is reserved;
/// - two identities that differ only in case, which a reader would take for
///   one;
/// - one principal id under two identities, so a principal is always one key;
/// - a principal with no role, or a reserved principal id;
/// - more than one principal holding [`Role::Administrator`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "IdentityMapFile")]
pub struct IdentityMap {
    /// Transport identity to principal. Code that fills this directly should
    /// call [`IdentityMap::validate`] afterwards.
    pub principals: BTreeMap<String, Principal>,
}

/// The file form of [`IdentityMap`], before it is checked.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityMapFile {
    #[serde(deserialize_with = "crate::unique_map::deserialize")]
    principals: BTreeMap<String, Principal>,
}

impl TryFrom<IdentityMapFile> for IdentityMap {
    type Error = IdentityMapError;

    fn try_from(file: IdentityMapFile) -> Result<Self, Self::Error> {
        let map = Self {
            principals: file.principals,
        };
        map.validate()?;
        Ok(map)
    }
}

impl IdentityMap {
    /// Parse and check a map from JSON.
    ///
    /// # Errors
    ///
    /// Returns an [`IdentityMapError`] naming the first problem.
    pub fn from_json(text: &str) -> Result<Self, IdentityMapError> {
        serde_json::from_str(text).map_err(|e| IdentityMapError(e.to_string()))
    }

    /// Check the rules listed on [`IdentityMap`].
    ///
    /// # Errors
    ///
    /// Returns an [`IdentityMapError`] naming the first problem.
    pub fn validate(&self) -> Result<(), IdentityMapError> {
        let err = |m: String| Err(IdentityMapError(m));
        let mut folded = BTreeSet::new();
        let mut ids = BTreeSet::new();
        let mut admins = 0_usize;
        for (identity, principal) in &self.principals {
            if let Err(why) = check_identity(identity) {
                return err(format!("identity {identity:?} {why}"));
            }
            if !folded.insert(identity.to_ascii_lowercase()) {
                return err(format!(
                    "identity {identity:?} differs from another only in case"
                ));
            }
            if reserved(principal.id.as_str()) {
                return err(format!("principal id {} is a reserved name", principal.id));
            }
            if !ids.insert(principal.id.clone()) {
                return err(format!(
                    "principal {} is mapped from more than one identity",
                    principal.id
                ));
            }
            if principal.roles.is_empty() {
                return err(format!("principal {} holds no role", principal.id));
            }
            if principal.has(Role::Administrator) {
                admins += 1;
            }
        }
        if admins > 1 {
            return err("more than one principal holds the administrator role".to_owned());
        }
        Ok(())
    }

    /// The principal for `identity`.
    ///
    /// The lookup is exact: no case folding, no trimming, no prefix match.
    ///
    /// # Errors
    ///
    /// Refuses with [`RefusalCode::UnknownPrincipal`] for an identity that is
    /// malformed or that the map does not name. There is no default
    /// principal.
    pub fn resolve(&self, identity: &TransportIdentity) -> Result<Principal, Refusal> {
        let unknown = || {
            Refusal::new(
                RefusalCode::UnknownPrincipal,
                "the transport identity is not mapped to any principal",
            )
        };
        if check_identity(&identity.0).is_err() {
            return Err(unknown());
        }
        self.principals
            .get(&identity.0)
            .cloned()
            .ok_or_else(unknown)
    }
}

/// The UGOS account role, as `user/current/user` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NasRole {
    /// `admin`.
    Admin,
    /// `users`, a standard account.
    Users,
}

impl NasRole {
    const fn wire(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Users => "users",
        }
    }
}

/// Required evidence from a fresh `user/current/user` response. The
/// general-purpose user listing type defaults missing status fields.
#[derive(Debug, Deserialize)]
pub struct SessionAccount {
    username: String,
    uid: i64,
    role: String,
    disabled: bool,
    is_expired: bool,
    expire_time: i64,
}

/// The operator's expected UGOS account. Checking a fresh response
/// requires an explicit call by the process that signs in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NasAccountExpectation {
    /// The login name, compared exactly.
    pub username: String,
    /// The numeric uid. Pinning it catches an account that was deleted and
    /// made again under the same name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<i64>,
    /// The role the account must have.
    pub role: NasRole,
}

/// Why the signed-in account is not the configured one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the NAS account check failed: {0}")]
pub struct NasAccountMismatch(pub String);

impl NasAccountExpectation {
    /// Check `account`, the answer of `user/current/user`, at `now` seconds
    /// since the Unix epoch.
    ///
    /// This is a pure function over the response, so it is tested with
    /// fixtures and needs no NAS.
    ///
    /// # Errors
    ///
    /// Returns a [`NasAccountMismatch`] when the name, uid or role differs, or
    /// when the account is disabled or expired.
    pub fn check(&self, account: &SessionAccount, now: u64) -> Result<(), NasAccountMismatch> {
        let fail = |m: String| Err(NasAccountMismatch(m));
        if account.username.is_empty() || account.username != self.username {
            return fail("the session belongs to another account".to_owned());
        }
        if let Some(uid) = self.uid
            && account.uid != uid
        {
            return fail(format!(
                "the account has uid {}, not the configured {uid}",
                account.uid
            ));
        }
        if account.role != self.role.wire() {
            return fail(format!(
                "the account's role is {:?}, not {:?}",
                account.role,
                self.role.wire()
            ));
        }
        if account.disabled || account.expire_time == 1 {
            return fail("the account is disabled".to_owned());
        }
        if account.expire_time == 0 || account.expire_time < -1 {
            return fail("the account expiry is unknown".to_owned());
        }
        let expired_by_time =
            account.expire_time > 1 && u64::try_from(account.expire_time).is_ok_and(|at| at <= now);
        if account.is_expired || expired_by_time {
            return fail("the account has expired".to_owned());
        }
        Ok(())
    }
}
