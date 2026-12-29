//! Declarative sandbox policy (Chapter 19 §19.1).
//!
//! YAML is parsed into strongly typed structs; every later module only reads
//! this typed view. Unknown fields are rejected so a typo cannot silently
//! weaken a policy.

pub mod validate;

use crate::driver::BackendCaps;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// Policy API version accepted by this engine.
pub const API_VERSION: &str = "minisb.dev/v1";
/// Policy kind accepted by this engine.
pub const POLICY_KIND: &str = "SandboxPolicy";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    Auto,
    Process,
    Firecracker,
    Wasmtime,
}

impl Backend {
    pub fn as_str(&self) -> &'static str {
        match self {
            Backend::Auto => "auto",
            Backend::Process => "process",
            Backend::Firecracker => "firecracker",
            Backend::Wasmtime => "wasmtime",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    #[default]
    None,
    Proxy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MountMode {
    Ro,
    Rw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OnTimeout {
    #[default]
    Kill,
    Warn,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    pub kind: String,
    pub metadata: Metadata,
    pub spec: Spec,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub name: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "camelCase")]
pub struct Spec {
    pub runtime: RuntimeSpec,
    pub image: ImageSpec,
    #[serde(default)]
    pub mounts: Vec<Mount>,
    #[serde(default)]
    pub masked_paths: Vec<String>,
    #[serde(default)]
    pub tmpfs: Vec<String>,
    pub limits: Limits,
    #[serde(default)]
    pub network: NetworkSpec,
    #[serde(default)]
    pub credentials: Vec<CredRule>,
    pub audit: AuditSpec,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeSpec {
    pub backend: Backend,
    pub timeout_seconds: u64,
    /// Optional entry command; `None` means the caller supplies one via
    /// `SandboxDriver::exec`.
    #[serde(default)]
    pub command: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ImageSpec {
    pub rootfs: String,
    pub readonly: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Mount {
    pub target: String,
    pub host: String,
    pub mode: MountMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// CPU limit in cores, e.g. `"2"` (also accepts a `"500m"` milli-core suffix).
    pub cpu: String,
    /// Memory limit, e.g. `"512Mi"`.
    pub memory: String,
    pub pids: u32,
    /// Disk quota for writable mounts, e.g. `"1Gi"`.
    #[serde(rename = "diskQuota")]
    pub disk_quota: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "camelCase")]
pub struct NetworkSpec {
    #[serde(default)]
    pub mode: NetworkMode,
    #[serde(default)]
    pub proxy_listen: Option<String>,
    #[serde(default)]
    pub egress: Vec<EgressRule>,
    #[serde(default = "default_true")]
    pub deny_metadata: bool,
}

impl Default for NetworkSpec {
    fn default() -> Self {
        Self {
            mode: NetworkMode::None,
            proxy_listen: None,
            egress: Vec::new(),
            deny_metadata: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EgressRule {
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CredRule {
    pub placeholder: String,
    pub upstream: String,
    pub inject: Inject,
    #[serde(rename = "match")]
    pub match_rule: MatchRule,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Inject {
    pub header: String,
    pub format: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "camelCase")]
pub struct MatchRule {
    pub host_suffix: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "camelCase")]
pub struct AuditSpec {
    pub output: String,
    #[serde(default)]
    pub on_timeout: OnTimeout,
    #[serde(default)]
    pub record_exec_receipt: bool,
}

/// Error returned while loading or validating a policy file.
#[derive(Debug, thiserror::Error)]
pub enum PolicyLoadError {
    #[error("cannot read policy: {0}")]
    Read(#[from] std::io::Error),
    #[error("invalid policy YAML/JSON: {0}")]
    Yaml(String),
    #[error("policy validation failed: {0}")]
    Invalid(String),
}

impl Policy {
    /// Parse a policy from YAML text without validating it.
    pub fn from_yaml_str(text: &str) -> Result<Policy, PolicyLoadError> {
        serde_yaml::from_str(text).map_err(|e| PolicyLoadError::Yaml(e.to_string()))
    }

    /// Load and validate a policy from a YAML file.
    pub fn load(path: &Path) -> Result<Policy, PolicyLoadError> {
        let text = std::fs::read_to_string(path)?;
        let policy = Policy::from_yaml_str(&text)?;
        policy
            .validate()
            .map_err(|errs| PolicyLoadError::Invalid(validate::format_errors(&errs)))?;
        Ok(policy)
    }

    /// Parse, validate, and return the policy.
    pub fn parse_and_validate(text: &str) -> Result<Policy, PolicyLoadError> {
        let policy = Policy::from_yaml_str(text)?;
        policy
            .validate()
            .map_err(|errs| PolicyLoadError::Invalid(validate::format_errors(&errs)))?;
        Ok(policy)
    }

    /// Validate combination-level rules; see [`validate::validate`].
    pub fn validate(&self) -> Result<(), Vec<validate::PolicyError>> {
        validate::validate(self)
    }

    /// Whether the workload requires running an arbitrary native ELF binary.
    /// Wasmtime is the only backend that cannot run native ELF; the policy
    /// asks for it implicitly unless it explicitly pins the wasmtime backend.
    pub fn requires_native_binary(&self) -> bool {
        !matches!(self.spec.runtime.backend, Backend::Wasmtime)
    }

    /// Capabilities a backend must provide to honour this policy (§19.3).
    pub fn required_caps(&self) -> BackendCaps {
        match self.spec.runtime.backend {
            Backend::Firecracker => BackendCaps {
                arbitrary_binary: true,
                kernel_isolation: true,
                memory_snapshot: false,
                gpu: false,
                cold_start_us: 0,
            },
            Backend::Wasmtime => BackendCaps {
                arbitrary_binary: false,
                kernel_isolation: false,
                memory_snapshot: false,
                gpu: false,
                cold_start_us: 0,
            },
            Backend::Process | Backend::Auto => BackendCaps {
                arbitrary_binary: true,
                kernel_isolation: false,
                memory_snapshot: false,
                gpu: false,
                cold_start_us: 0,
            },
        }
    }
}
