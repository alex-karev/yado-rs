use std::path::PathBuf;

/// Network namespace selection for a container.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Network {
    /// Share the caller's network namespace. This is the default.
    #[default]
    Host,
    /// Create an isolated network namespace without configuring connectivity.
    None,
    /// Join an existing network namespace at an absolute host path.
    ///
    /// The caller owns the namespace and its networking configuration. The
    /// runtime needs permission to join it. The path must be UTF-8 and contain
    /// no NUL; validation occurs at spawn.
    Namespace(PathBuf),
}

