//! The guard's operator-owned configuration.
//!
//! One JSON file, readable by the guard's account, names the NAS, the state
//! directory, who the transport identities are, what each role may do, which
//! resources nothing may touch, and how the VM and Compose areas behave.
//! Unknown fields are refused at every level this module defines, so a typo
//! never silently turns a setting off.
//!
//! The NAS password is not in this file. The file only names a second file
//! that holds it, which the guard reads when it first needs the NAS and
//! refuses to read when anyone but its owner may.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use ugos_client::{CertFingerprint, Credentials, TlsPolicy};

use crate::capacity::CapacityConfig;
use crate::id::ResourceRef;
use crate::nas::compose::ComposeConfig;
use crate::nas::vm::VmConfig;
use crate::ownership::OwnershipFile;
use crate::policy::Policy;
use crate::principal::{IdentityMap, Principal, TransportIdentity};
use crate::refusal::Refusal;

/// Largest configuration or credentials file read. Anything bigger is a
/// mistake, not a configuration.
const MAX_FILE: u64 = 1024 * 1024;

/// The file name of the ownership record inside the state directory.
pub const OWNERSHIP_FILE: &str = "ownership.json";
/// The file name of the receipt chain inside the state directory.
pub const AUDIT_FILE: &str = "audit.jsonl";
/// The file name of the lock inside the state directory.
pub const LOCK_FILE: &str = "lock";

/// Why the configuration could not be used.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// A file could not be read.
    #[error("cannot read {path}: {source}")]
    Read {
        /// The file.
        path: PathBuf,
        /// The operating system's error.
        source: std::io::Error,
    },
    /// A file is larger than any sensible configuration.
    #[error("{0} is too large")]
    TooLarge(PathBuf),
    /// A file does not parse.
    #[error("cannot parse {path}: {message}")]
    Parse {
        /// The file.
        path: PathBuf,
        /// What the parser said; never the value at fault.
        message: String,
    },
    /// The configuration parses but is not usable.
    #[error("invalid configuration: {0}")]
    Invalid(String),
    /// The credentials file may be read by others than its owner.
    #[error("{0} must not be readable or writable by group or others")]
    Exposed(PathBuf),
}

/// Where the NAS is and how to sign in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NasTarget {
    /// Account required on the authenticated session.
    pub account: crate::principal::NasAccountExpectation,
    /// Host name or address.
    pub host: String,
    /// HTTPS port.
    #[serde(default = "default_port")]
    pub port: u16,
    /// SHA-256 fingerprint of the NAS certificate, as hex with or without
    /// colons. Required: the guard never trusts on first use.
    pub fingerprint: String,
    /// A JSON file holding the sign-in, owned by the guard's account and
    /// readable by nobody else. See [`CredentialsFile`].
    pub credentials_file: PathBuf,
}

const fn default_port() -> u16 {
    9443
}

impl NasTarget {
    /// The pinned TLS policy for the NAS.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Invalid`] for a malformed fingerprint.
    pub fn tls(&self) -> Result<TlsPolicy, ConfigError> {
        if self.fingerprint.contains(':') && self.fingerprint.split(':').any(|byte| byte.len() != 2)
        {
            return Err(ConfigError::Invalid(
                "nas.fingerprint requires hex byte pairs".into(),
            ));
        }
        CertFingerprint::from_hex(&self.fingerprint.replace(':', ""))
            .map(TlsPolicy::Pinned)
            .map_err(|e| ConfigError::Invalid(format!("nas.fingerprint: {e}")))
    }

    /// Read the sign-in from [`Self::credentials_file`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Exposed`] when group or others have any access
    /// to the file, and a read or parse error otherwise.
    pub fn credentials(&self) -> Result<Credentials, ConfigError> {
        check_private(&self.credentials_file)?;
        let text = read_small(&self.credentials_file)?;
        let file: CredentialsFile =
            serde_json::from_str(&text).map_err(|e| ConfigError::Parse {
                path: self.credentials_file.clone(),
                message: e.to_string(),
            })?;
        if file.username != self.account.username {
            return Err(ConfigError::Invalid("credential account mismatch".into()));
        }
        Ok(Credentials {
            username: file.username,
            password: file.password,
            otp: None,
            otp_secret: file.otp_secret,
        })
    }
}

/// The credentials file: `{"username": "...", "password": "..."}`, with an
/// optional `otp_secret` for an account with an authenticator.
///
/// A reusable configuration needs a fresh code for each new process.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialsFile {
    username: String,
    password: String,
    #[serde(default)]
    otp_secret: Option<String>,
}

/// The whole configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardConfig {
    /// The NAS.
    pub nas: NasTarget,
    /// Where the ownership record, the receipt chain and the lock live. Must
    /// belong to the guard's account.
    pub state_dir: PathBuf,
    /// Transport identity to principal. An identity not named here is
    /// refused; there is no default principal.
    pub identities: IdentityMap,
    /// What each role may do. Required, so the file shows exactly what is
    /// allowed; the built-in matrix is [`Policy::default`].
    pub policy: Policy,
    /// Resources no action may touch, whoever asks. Replaces whatever the
    /// ownership record lists as protected.
    #[serde(default)]
    pub protected: Vec<ResourceRef>,
    /// The VM area.
    #[serde(default)]
    pub vm: VmConfig,
    /// The Compose area.
    #[serde(default)]
    pub compose: ComposeConfig,
    /// Limits for everything the guard manages together. Left out, nothing can
    /// be created, started or made larger.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity: Option<CapacityConfig>,
    /// Owner grants. Left out, every grant is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants: Option<crate::grant::GrantConfig>,
}

/// Where spent grant nonces are kept, inside the state directory.
pub const GRANT_NONCE_FILE: &str = "grant-nonces.json";

impl GuardConfig {
    /// Parse a configuration from JSON text.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Parse`] for text that does not parse and
    /// [`ConfigError::Invalid`] for one that is not usable.
    pub fn from_json(text: &str, path: &Path) -> Result<Self, ConfigError> {
        let config: Self = serde_json::from_str(text).map_err(|e| ConfigError::Parse {
            path: path.to_owned(),
            message: e.to_string(),
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Read and parse the configuration at `path`.
    ///
    /// # Errors
    ///
    /// Returns the read, parse or validation error.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = read_small(path)?;
        Self::from_json(&text, path)
    }

    /// Check what parsing alone cannot.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Invalid`] for a blank host, a malformed
    /// fingerprint, a relative state directory or credentials file, or an
    /// empty transport identity.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Some(grants) = &self.grants {
            // The same checks the verifier makes when it starts, so a bad key
            // or limit fails at load and not at the first grant.
            let _ = crate::grant::Ed25519Grants::new(grants, self.state_dir.join(GRANT_NONCE_FILE))
                .map_err(|e| ConfigError::Invalid(format!("grants: {}", e.0)))?;
        }
        if let Some(capacity) = &self.capacity {
            capacity
                .validate()
                .map_err(|e| ConfigError::Invalid(format!("capacity: {e}")))?;
        }
        if self.nas.host.trim().is_empty() {
            return Err(ConfigError::Invalid("nas.host is empty".into()));
        }
        let account = &self.nas.account;
        if account.username.trim().is_empty() || account.uid.is_none_or(|id| id < 0) {
            return Err(ConfigError::Invalid(
                "nas.account requires a login and numeric uid".into(),
            ));
        }
        let _ = self.nas.tls()?;
        if !self.state_dir.is_absolute() {
            return Err(ConfigError::Invalid(
                "state_dir must be an absolute path".into(),
            ));
        }
        if !self.nas.credentials_file.is_absolute() {
            return Err(ConfigError::Invalid(
                "nas.credentials_file must be an absolute path".into(),
            ));
        }
        if self
            .identities
            .principals
            .keys()
            .any(|k| k.trim().is_empty() || k.trim() != k)
        {
            return Err(ConfigError::Invalid(
                "transport identities must be non-empty and carry no surrounding spaces".into(),
            ));
        }
        Ok(())
    }

    /// The principal the transport identity `name` maps to.
    ///
    /// # Errors
    ///
    /// Refuses with [`crate::RefusalCode::UnknownPrincipal`] for a name the
    /// map does not hold.
    pub fn resolve(&self, name: &str) -> Result<Principal, Refusal> {
        self.identities.resolve(&TransportIdentity(name.to_owned()))
    }

    /// The ownership record's file.
    #[must_use]
    pub fn ownership_file(&self) -> OwnershipFile {
        OwnershipFile::new(self.state_dir.join(OWNERSHIP_FILE))
    }

    /// The receipt chain's path.
    #[must_use]
    pub fn audit_path(&self) -> PathBuf {
        self.state_dir.join(AUDIT_FILE)
    }

    /// The lock file's path.
    #[must_use]
    pub fn lock_path(&self) -> PathBuf {
        self.state_dir.join(LOCK_FILE)
    }
}

/// Read a file of at most [`MAX_FILE`] bytes as UTF-8.
fn read_small(path: &Path) -> Result<String, ConfigError> {
    let read = |source| ConfigError::Read {
        path: path.to_owned(),
        source,
    };
    let meta = fs::metadata(path).map_err(read)?;
    if meta.len() > MAX_FILE {
        return Err(ConfigError::TooLarge(path.to_owned()));
    }
    fs::read_to_string(path).map_err(read)
}

/// Refuse a file that group or others may access in any way.
#[cfg(unix)]
fn check_private(path: &Path) -> Result<(), ConfigError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::metadata(path).map_err(|source| ConfigError::Read {
        path: path.to_owned(),
        source,
    })?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(ConfigError::Exposed(path.to_owned()));
    }
    Ok(())
}

/// Elsewhere the file's access list is the operator's to set; the guard has
/// no portable way to read it.
#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
const fn check_private(_: &Path) -> Result<(), ConfigError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use serde_json::{Value, json};

    use super::*;
    use crate::principal::Role;
    use crate::refusal::RefusalCode;

    fn example() -> Value {
        json!({
            "nas": {
                "host": "nas.invalid",
                "fingerprint": "ab".repeat(32),
                "account": {"username": "guard", "uid": 1007, "role": "users"},
                "credentials_file": "/var/lib/ugos-guard/credentials.json"
            },
            "state_dir": "/var/lib/ugos-guard/state",
            "identities": {"principals": {
                "key-worker-1": {"id": "worker-1", "roles": ["dev_operator"]}
            }},
            "policy": serde_json::to_value(Policy::default()).unwrap(),
            "protected": [{"kind": "vm", "id": "keep-me"}],
            "vm": {"enabled": true},
            "compose": {"enabled": false}
        })
    }

    fn parse(value: &Value) -> Result<GuardConfig, ConfigError> {
        GuardConfig::from_json(&value.to_string(), Path::new("config.json"))
    }

    #[test]
    fn fingerprint_accepts_only_plain_hex_or_separated_bytes() {
        let mut config = example();
        config["nas"]["fingerprint"] = json!(["ab"; 32].join(":"));
        assert!(parse(&config).is_ok());
        config["nas"]["fingerprint"] = json!(format!(":{}", "ab".repeat(32)));
        assert!(parse(&config).is_err());
    }

    #[test]
    fn the_example_parses_and_resolves_identities() {
        let config = parse(&example()).unwrap();
        assert_eq!(config.nas.port, 9443);
        assert!(config.vm.enabled);
        let p = config.resolve("key-worker-1").unwrap();
        assert_eq!(p.id.as_str(), "worker-1");
        assert!(p.has(Role::DevOperator));
        assert_eq!(
            config.resolve("worker-1").unwrap_err().code,
            RefusalCode::UnknownPrincipal
        );
        assert_eq!(
            config.resolve("").unwrap_err().code,
            RefusalCode::UnknownPrincipal
        );
        assert_eq!(
            config.audit_path(),
            Path::new("/var/lib/ugos-guard/state/audit.jsonl")
        );
    }

    #[test]
    fn unknown_fields_are_refused() {
        let mut top = example();
        top["listen"] = json!("0.0.0.0:8080");
        assert!(matches!(parse(&top), Err(ConfigError::Parse { .. })));
        let mut nas = example();
        nas["nas"]["password"] = json!("x");
        assert!(matches!(parse(&nas), Err(ConfigError::Parse { .. })));
        let mut vm = example();
        vm["vm"]["privileged"] = json!(true);
        assert!(matches!(parse(&vm), Err(ConfigError::Parse { .. })));
    }

    #[test]
    fn grant_settings_are_checked_at_load() {
        let mut config = example();
        config["grants"] = json!({"trusted_keys": [], "max_ttl_secs": 99_999});
        assert!(matches!(parse(&config), Err(ConfigError::Invalid(_))));
        config["grants"] = json!({"trusted_keys": [], "unknown": true});
        assert!(matches!(parse(&config), Err(ConfigError::Parse { .. })));
        config["grants"] = json!({"trusted_keys": []});
        assert!(parse(&config).unwrap().grants.is_some());
        // Left out: no verifier, every grant refused.
        assert!(parse(&example()).unwrap().grants.is_none());
    }

    #[test]
    fn the_policy_must_be_written_out() {
        let mut config = example();
        let _ = config.as_object_mut().unwrap().remove("policy");
        assert!(matches!(parse(&config), Err(ConfigError::Parse { .. })));
    }

    #[test]
    fn unusable_values_are_refused() {
        for (pointer, value) in [
            ("/nas/host", json!(" ")),
            ("/nas/fingerprint", json!("not-hex")),
            ("/state_dir", json!("relative/state")),
            ("/nas/account/username", json!(" ")),
            ("/nas/account/uid", json!(null)),
            ("/nas/credentials_file", json!("credentials.json")),
        ] {
            let mut config = example();
            *config.pointer_mut(pointer).unwrap() = value;
            assert!(
                matches!(parse(&config), Err(ConfigError::Invalid(_))),
                "{pointer}"
            );
        }
        let mut config = example();
        config["identities"]["principals"][" spaced"] = json!({"id": "w", "roles": ["observer"]});
        // The identity map checks itself while it is read.
        assert!(matches!(
            parse(&config),
            Err(ConfigError::Invalid(_) | ConfigError::Parse { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn the_credentials_file_must_be_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "ugos-guard-config-{}-{}",
            std::process::id(),
            crate::executor::system_now()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("credentials.json");
        fs::write(
            &path,
            r#"{"username": "guard", "password": "example-only"}"#,
        )
        .unwrap();
        let mut config = example();
        config["nas"]["credentials_file"] = json!(path);
        let config = parse(&config).unwrap();

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            config.nas.credentials(),
            Err(ConfigError::Exposed(_))
        ));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let creds = config.nas.credentials().unwrap();
        assert_eq!(creds.username, "guard");
        assert!(creds.otp.is_none());

        fs::write(
            &path,
            r#"{"username": "g", "password": "p", "otp": "123456"}"#,
        )
        .unwrap();
        assert!(matches!(
            config.nas.credentials(),
            Err(ConfigError::Parse { .. })
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
