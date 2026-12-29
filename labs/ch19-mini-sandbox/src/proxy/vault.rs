//! Credential keeper: maps placeholder -> real token (§19.2 module 3).
//!
//! The real token never enters the sandbox, is never written to the audit log,
//! and is redacted from `Debug` output. In production the keeper is an mTLS
//! service (`credentials.upstream`); in this offline lab the vault is loaded
//! in-process from environment variables, which keeps the proxy fully testable
//! without a PKI.

use crate::policy::CredRule;
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// A token value whose `Debug` never reveals the secret.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(***)")
    }
}

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("credential not found for placeholder {0}")]
    Missing(String),
    #[error("credential lease expired for placeholder {0}")]
    Expired(String),
    #[error("vault lock poisoned")]
    Poisoned,
}

#[derive(Clone)]
struct Entry {
    secret: Secret,
    expires_at: Option<Instant>,
}

/// Thread-safe token cache with optional lease expiry.
#[derive(Clone, Default)]
pub struct CredentialVault {
    entries: Arc<RwLock<HashMap<String, Entry>>>,
}

impl CredentialVault {
    pub fn new() -> Self {
        Self::default()
    }

    /// Store a non-expiring token for `placeholder`.
    pub fn insert(&self, placeholder: impl Into<String>, token: impl Into<String>) {
        self.insert_with_ttl(placeholder, token, None);
    }

    /// Store a token; `ttl` simulates a lease from the credential keeper.
    pub fn insert_with_ttl(
        &self,
        placeholder: impl Into<String>,
        token: impl Into<String>,
        ttl: Option<Duration>,
    ) {
        if let Ok(mut map) = self.entries.write() {
            map.insert(
                placeholder.into(),
                Entry {
                    secret: Secret::new(token),
                    expires_at: ttl.map(|d| Instant::now() + d),
                },
            );
        }
    }

    /// Load tokens declared by the policy from environment variables named
    /// `MINISB_CRED_<PLACEHOLDER>` with surrounding underscores trimmed
    /// (e.g. `__PYPI_TOKEN__` -> `MINISB_CRED_PYPI_TOKEN`).
    pub fn from_env(creds: &[CredRule]) -> Self {
        let vault = Self::new();
        for rule in creds {
            let key = env_var_name(&rule.placeholder);
            if let Ok(value) = std::env::var(&key) {
                if !value.is_empty() {
                    vault.insert(rule.placeholder.clone(), value);
                }
            }
        }
        vault
    }

    /// Fetch the real token for a placeholder (lease-checked).
    pub async fn fetch(&self, placeholder: &str) -> Result<String, VaultError> {
        let map = self.entries.read().map_err(|_| VaultError::Poisoned)?;
        let entry = map
            .get(placeholder)
            .ok_or_else(|| VaultError::Missing(placeholder.to_string()))?;
        if let Some(exp) = entry.expires_at {
            if Instant::now() >= exp {
                return Err(VaultError::Expired(placeholder.to_string()));
            }
        }
        Ok(entry.secret.expose().to_string())
    }

    /// Drop a token (e.g. after lease revocation).
    pub fn invalidate(&self, placeholder: &str) {
        if let Ok(mut map) = self.entries.write() {
            map.remove(placeholder);
        }
    }
}

/// Environment variable name for a placeholder.
pub fn env_var_name(placeholder: &str) -> String {
    let norm = placeholder.trim_matches('_').to_ascii_uppercase();
    format!("MINISB_CRED_{norm}")
}
