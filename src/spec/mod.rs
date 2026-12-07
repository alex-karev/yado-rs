//! OCI resource limits, capabilities and seccomp profiles applied at container startup.
//!
//! Cgroup enforcement depends on host controllers, runtime support and delegation.
//! POSIX limits apply per process, not to the container as a whole.

mod capabilities;
mod devices;
mod limits;
mod seccomp;

pub(crate) use capabilities::{all_capabilities, apply_capabilities, default_capabilities};
pub(crate) use devices::host_devices;
pub(crate) use limits::DEFAULT_LIMITS;
pub(crate) use seccomp::{DEFAULT_SECCOMP, load_seccomp};

pub use oci_spec::runtime::*;
