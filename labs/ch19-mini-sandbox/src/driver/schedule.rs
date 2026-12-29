//! Policy -> backend capability matching (§19.3). Never silently downgrades.

use super::SandboxDriver;
use crate::policy::{Backend, Policy};

/// Pick a backend that can honour every capability the policy requires.
/// Explicit `runtime.backend` (anything but `auto`) pins the backend. If no
/// driver matches, fail instead of running on a weaker backend.
pub fn choose<'a>(
    policy: &Policy,
    drivers: &'a [Box<dyn SandboxDriver>],
) -> anyhow::Result<&'a dyn SandboxDriver> {
    let need = policy.required_caps();
    let explicit: Option<Backend> = match policy.spec.runtime.backend {
        Backend::Auto => None,
        ref other => Some(other.clone()),
    };
    let needs_native = policy.requires_native_binary();
    for d in drivers {
        if let Some(requested) = &explicit {
            if &d.kind() != requested {
                continue;
            }
        }
        let caps = d.capabilities();
        let missing = need.missing_in(&caps);
        if !missing.is_empty() {
            continue;
        }
        if needs_native && !caps.arbitrary_binary {
            continue;
        }
        return Ok(d.as_ref());
    }
    Err(anyhow::anyhow!(
        "no backend satisfies policy (required: {:?}, backend: {}); refusing to silently downgrade isolation",
        need,
        policy.spec.runtime.backend.as_str()
    ))
}
