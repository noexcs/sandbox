//! Shared error type for the engine.

use thiserror::Error;

/// Top-level engine error. Linux-only operations return
/// [`SandboxError::UnsupportedPlatform`] on non-Linux hosts instead of panicking.
#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("unsupported platform: {0}")]
    UnsupportedPlatform(&'static str),

    #[error("policy validation failed: {0}")]
    Policy(String),

    #[error("invalid state: {0}")]
    InvalidState(String),

    #[error("backend unavailable: {0}")]
    BackendUnavailable(String),

    #[error("audit error: {0}")]
    Audit(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}
