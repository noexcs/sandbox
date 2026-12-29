//! `minisb` — the policy-driven sandbox engine from Chapter 19.
//!
//! Portable modules (policy, egress/SSRF checks, HTTP proxy, audit hash chain,
//! PSI parsing, BPF program construction) compile and are tested on any OS.
//! Linux-only syscall modules return [`error::SandboxError::UnsupportedPlatform`]
//! elsewhere.

pub mod auditor;
pub mod driver;
pub mod error;
pub mod filters;
pub mod isolator;
pub mod policy;
pub mod proxy;
