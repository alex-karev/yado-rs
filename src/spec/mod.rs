//! OCI resource limits, capabilities and seccomp profiles applied at container startup.
//!
//! Cgroup enforcement depends on host controllers, runtime support and delegation.
//! POSIX limits apply per process, not to the container as a whole.

mod capabilities;
mod devices;
mod limits;
mod seccomp;

pub(crate) use capabilities::apply_capabilities;
pub(crate) use devices::host_devices;
pub(crate) use limits::DEFAULT_LIMITS;
pub(crate) use seccomp::{DEFAULT_SECCOMP, all_capabilities};

pub use oci_spec::runtime::*;
