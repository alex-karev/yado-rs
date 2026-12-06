//! Default OCI resource settings used by the container builder.

use std::sync::LazyLock;

use oci_spec::runtime::LinuxResources;

// No workload-specific ceilings. A mandatory PID limit would require a
// delegated PIDs controller even for callers that do not request limits.
pub(crate) static DEFAULT_LIMITS: LazyLock<LinuxResources> = LazyLock::new(LinuxResources::default);
