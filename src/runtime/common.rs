use std::{
    ffi::OsString,
    path::Path,
    process::{Output, Stdio},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use tokio::process::Command;

use crate::container::Container;

/// Backend for creating, executing commands in, and deleting OCI containers.
///
/// Select an implementation with [`crate::ContainerBuilder::runtime`]. Implementations
/// must be thread-safe and use `#[async_trait::async_trait]` on their `impl` block;
/// external crates need the `async-trait` dependency. Container accessors expose the
/// ID, runtime state directory, systemd selection and exec configuration to the backend.
/// When [`Container::systemd`] is true, a backend should use systemd for cgroup
/// management or return an error if it cannot honor the request.
///
/// The builder supplies an OCI bundle with a root overlay mount. Its startup
/// command comes from the image unless the caller overrides it. A backend must
/// support that bundle configuration.
/// Asynchronous methods should not block the Tokio executor.
#[async_trait::async_trait]
pub trait Runtime: Send + Sync {
    /// Stable backend name used for the default runtime state directory.
    ///
    /// Must contain only ASCII letters, digits, `-`, `_` or `.`, and must not
    /// be empty, `.` or `..`.
    /// Use the same name regardless of a custom executable path.
    fn name(&self) -> &str;

    /// Construct a backend configured to use the given executable path or name.
    ///
    /// This constructor is not called by the builder; backends can also offer their
    /// own constructors or use `Default` for additional configuration.
    fn new(path: impl Into<String>) -> Self
    where
        Self: Sized;

    /// Create and start the container from `bundle`, which contains `config.json`.
    ///
    /// The container already has an ID and runtime state directory. Destruction may
    /// be requested even if this method fails or is cancelled partway through startup.
    async fn spawn(&self, container: &Container, bundle: &Path) -> Result<()>;

    /// Run `args` inside the container and capture its status, stdout and stderr.
    ///
    /// Apply the configured user, cwd and environment overrides. A nonzero command
    /// exit status should be returned in `Output`, not treated as a backend error.
    async fn exec(&self, container: &Container, args: Vec<OsString>) -> Result<Output>;

    /// Query whether the container is currently running. This is a snapshot;
    /// it may stop before a subsequent operation. The default is unsupported.
    async fn is_running(&self, _container: &Container) -> Result<bool> {
        bail!(
            "Runtime {} does not support querying container state",
            self.name()
        )
    }

    /// Identify a stopped-container diagnostic in an unsuccessful exec result.
    ///
    /// The default returns false. Backends should match a distinctive diagnostic,
    /// accounting for their runtime's exit code and stderr format.
    fn is_dead(&self, _output: &Output) -> bool {
        false
    }

    /// Stop the container and release runtime state and mounts for `id`.
    ///
    /// This may be called after a partial or failed spawn, or retried after a prior
    /// call. Implementations should tolerate a container that is already absent.
    /// The library removes its own container storage only after this succeeds.
    async fn destroy(&self, container: &Container, id: &str) -> Result<()>;

    /// Return an executable and argument prefix for running a shell command.
    ///
    /// The first element is the executable; append a shell command string as the
    /// final argument. The resulting process must forward stdin and apply the same
    /// user, cwd and environment overrides as [`Runtime::exec`]. This method only
    /// constructs the prefix; it does not start a process.
    fn transport(&self, container: &Container) -> Result<Vec<OsString>>;
}

// Query OCI state without treating runtime errors as a stopped container.
pub(super) async fn query_running(
    mut command: Command,
    container: &Container,
    runtime: &str,
) -> Result<bool> {
    let id = container
        .id()
        .context("Container has not been spawned or has been destroyed")?;
    let output = command
        .args(["state", "--", id])
        .stdin(Stdio::null())
        .output()
        .await
        .with_context(|| format!("Failed to start {runtime} state"))?;
    if !output.status.success() {
        bail!(
            "{runtime} state failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let state: serde_json::Value = serde_json::from_slice(&output.stdout)
        .with_context(|| format!("Failed to parse {runtime} state"))?;
    match state.get("status").and_then(|value| value.as_str()) {
        Some("running") => Ok(true),
        Some("created" | "stopped" | "paused") => Ok(false),
        Some(status) => bail!("Unexpected {runtime} container status: {status}"),
        None => bail!("Missing or invalid status in {runtime} state"),
    }
}

// Read and validate the readiness timeout in seconds, defaulting to five seconds.
pub(super) fn get_timeout() -> Result<Duration> {
    let seconds = match std::env::var("YADO_SPAWN_TIMEOUT") {
        Ok(value) => value
            .parse::<u64>()
            .context("YADO_SPAWN_TIMEOUT must be a positive integer in seconds")?,
        Err(std::env::VarError::NotPresent) => 5,
        Err(error) => return Err(error).context("Failed to read YADO_SPAWN_TIMEOUT"),
    };
    if seconds == 0 {
        bail!("YADO_SPAWN_TIMEOUT must be greater than zero");
    }
    Ok(Duration::from_secs(seconds))
}
