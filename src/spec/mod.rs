//! OCI resource limits, capabilities and seccomp profiles applied at container startup.
//!
//! Cgroup enforcement depends on host controllers, runtime support and delegation.
//! POSIX limits apply per process, not to the container as a whole.

mod capabilities;
mod devices;
mod limits;
mod seccomp;
mod network;

pub(crate) use capabilities::{
    all_capabilities, apply_capabilities, default_capabilities, parse_capability,
};
pub(crate) use devices::host_devices;
pub(crate) use limits::DEFAULT_LIMITS;
pub use limits::{Resources, Rlimits};
pub use seccomp::Seccomp;
pub use network::Network;
pub(crate) use seccomp::DEFAULT_SECCOMP;
