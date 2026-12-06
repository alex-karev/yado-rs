use std::{os::unix::ffi::OsStrExt, path::PathBuf};

use anyhow::{Context, Result, bail};
use oci_spec::runtime::{
    Linux, LinuxNamespaceBuilder, LinuxNamespaceType, MountBuilder, Spec, User,
};
use sha2::{Digest, Sha256};
use tokio::fs;
use uuid::Uuid;

use crate::{
    limits::{LinuxResources, PosixRlimit},
    rootfs::build_rootfs,
    runtime::Runtime,
};

use super::Container;

/// Source used to prepare a container's base OCI bundle.
#[derive(Debug, Clone)]
pub enum ContainerSource {
    /// Path to a Dockerfile; its parent is the build context.
    Build(PathBuf),
    /// Image name to pull or reuse from Buildah's local storage.
    Image(String),
    /// Existing OCI bundle containing config.json and rootfs/.
    Rootfs(PathBuf),
}

/// Builder for a container and its runtime configuration.
pub struct ContainerBuilder {
    container: Container,
    source: ContainerSource,
    command: Option<String>,
    mounts: Vec<Mount>,
    network: bool,
    runtime_state_override: bool,
}

/// Bind mount from a host source to a container target.
struct Mount {
    source: PathBuf,
    target: PathBuf,
    readonly: bool,
}

impl ContainerBuilder {
    /// Configure a source, using the system cache directory for container storage and state.
    ///
    /// # Panics
    /// Panics if `dirs::cache_dir()` cannot resolve the system cache directory.
    pub fn new(source: ContainerSource) -> Self {
        let cache = dirs::cache_dir()
            .expect("Failed to resolve system cache directory")
            .join("yado");
        let mut container = Container::default();
        container.storage_path = cache.join("storage");
        container.runtime_state = cache.join("state");
        container.source_hash = match &source {
            ContainerSource::Build(path) => {
                let mut hash = Sha256::new();
                hash.update(b"build\0");
                hash.update(path.as_os_str().as_bytes());
                Some(format!("{:x}", hash.finalize()))
            }
            ContainerSource::Image(name) => {
                let mut hash = Sha256::new();
                hash.update(b"image\0");
                hash.update(name.as_bytes());
                Some(format!("{:x}", hash.finalize()))
            }
            ContainerSource::Rootfs(_) => None,
        };
        Self {
            container,
            source,
            command: None,
            mounts: Vec::new(),
            network: true,
            runtime_state_override: false,
        }
    }

    /// Override the runtime state path, used unchanged regardless of the runtime.
    /// Defaults to `<system cache>/yado/state/<runtime name>`.
    pub fn runtime_state(mut self, path: impl Into<PathBuf>) -> Self {
        self.container.runtime_state = path.into();
        self.runtime_state_override = true;
        self
    }

    /// Override the writable container storage path.
    pub fn storage_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.container.storage_path = path.into();
        self
    }

    /// Request systemd cgroup management. Disabled by default; false leaves the runtime default.
    ///
    /// This does not run systemd inside the container or configure resource limits.
    pub fn systemd(mut self, enabled: bool) -> Self {
        self.container.systemd = enabled;
        self
    }

    /// Replace the base OCI cgroup resources at startup.
    ///
    /// Enforcement requires host controller support and cgroup delegation.
    /// When unset, the base config's resources are preserved.
    pub fn resources(mut self, resources: LinuxResources) -> Self {
        self.container.resources = Some(resources);
        self
    }

    /// Replace the base OCI process limits at startup.
    ///
    /// An empty list clears the base limits. These are per-process limits,
    /// not container-wide limits. When unset, the base limits are preserved.
    pub fn rlimits(mut self, rlimits: Vec<PosixRlimit>) -> Self {
        self.container.rlimits = Some(rlimits);
        self
    }

    /// Replace the image's startup command with a shell command (`/bin/sh -c`).
    ///
    /// Overrides any earlier call to `command` or [`Self::keep_alive`].
    pub fn command(mut self, command: impl Into<String>) -> Self {
        self.command = Some(command.into());
        self
    }

    /// Keep PID 1 alive using `exec /bin/sleep infinity` through `/bin/sh -c`.
    ///
    /// Requires `/bin/sh` and `/bin/sleep` in the image. Overrides any earlier
    /// call to [`Self::command`] or `keep_alive`.
    pub fn keep_alive(mut self) -> Self {
        self.command = Some("exec /bin/sleep infinity".into());
        self
    }

    /// Set the container process UID and GID instead of the default root user.
    pub fn user(mut self, uid: u32, gid: u32) -> Self {
        self.container.user = Some((uid, gid));
        self
    }

    /// Set an absolute working directory inside the container.
    pub fn cwd(mut self, path: impl Into<PathBuf>) -> Self {
        self.container.cwd = Some(path.into());
        self
    }

    /// Add or override a container environment variable while preserving image defaults.
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.container.env.insert(key.into(), value.into());
        self
    }

    /// Select a runtime backend, including a custom [`Runtime`] implementation.
    pub fn runtime(mut self, runtime: impl Runtime + 'static) -> Self {
        self.container.runtime = Box::new(runtime);
        self
    }

    /// Add a read-only mount from a host source to a container target.
    pub fn mount_ro(mut self, source: impl Into<PathBuf>, target: impl Into<PathBuf>) -> Self {
        self.mounts.push(Mount {
            source: source.into(),
            target: target.into(),
            readonly: true,
        });
        self
    }

    /// Add a read-write mount from a host source to a container target.
    pub fn mount_rw(mut self, source: impl Into<PathBuf>, target: impl Into<PathBuf>) -> Self {
        self.mounts.push(Mount {
            source: source.into(),
            target: target.into(),
            readonly: false,
        });
        self
    }

    /// Share the caller's network when enabled, or isolate networking when disabled.
    pub fn network(mut self, enabled: bool) -> Self {
        self.network = enabled;
        self
    }

    // Resolve only after the final runtime selection, preserving explicit paths.
    fn resolve_runtime_state(&mut self) -> Result<()> {
        if !self.runtime_state_override {
            let name = self.container.runtime.name();
            if name.is_empty()
                || name == "."
                || name == ".."
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
            {
                bail!("Invalid runtime name: {name:?}; expected a filesystem-safe path component");
            }
            self.container.runtime_state.push(name);
        }
        Ok(())
    }

    /// Prepare the rootfs and OCI config, then create and start the container.
    pub async fn spawn(mut self) -> Result<Container> {
        self.resolve_runtime_state()?;
        let container = &mut self.container;

        // Reject repeated spawning.
        if container.id.is_some() {
            bail!("Container already has an ID");
        }

        // Generate and store the container ID.
        let id = Uuid::new_v4().to_string();
        container.id = Some(id.clone());

        // Create the overlay and bundle directories.
        let directory = std::path::absolute(&container.storage_path)?.join(&id);
        for name in ["work", "merge", "upper", "bundle"] {
            fs::create_dir_all(directory.join(name))
                .await
                .with_context(|| format!("Failed to create container {name} directory"))?;
        }

        // Keep generated bundles outside per-container storage so cleanup preserves them.
        let rootfs = if let Some(hash) = &container.source_hash {
            let base = container.storage_path.join("base").join(hash);
            fs::create_dir_all(&base)
                .await
                .context("Failed to create cached rootfs directory")?;
            build_rootfs(self.source, base).await?
        } else {
            build_rootfs(self.source, &directory).await?
        };

        // Read and parse the base OCI config.
        let bytes = fs::read(rootfs.join("config.json"))
            .await
            .context("Failed to read base rootfs config")?;
        let mut config: Spec =
            serde_json::from_slice(&bytes).context("Failed to parse base rootfs config")?;

        // Set process identity, optional working directory and environment overrides.
        let process = config
            .process_mut()
            .as_mut()
            .context("Base rootfs config has no process")?;
        // Preserve the image command unless the caller explicitly overrides it.
        if let Some(command) = self.command {
            process.set_args(Some(vec!["/bin/sh".into(), "-c".into(), command]));
        }
        if let Some(rlimits) = &container.rlimits {
            process.set_rlimits(Some(rlimits.clone()));
        }
        process.set_terminal(Some(false));
        let (uid, gid) = container.user.unwrap_or((0, 0));
        let mut user = User::default();
        user.set_uid(uid);
        user.set_gid(gid);
        process.set_user(user);
        if let Some(cwd) = &container.cwd {
            if !cwd.is_absolute() {
                bail!(
                    "Container working directory must be absolute: {}",
                    cwd.display()
                );
            }
            process.set_cwd(cwd.clone());
        }
        let env = process.env_mut().get_or_insert_with(Vec::new);
        for (key, value) in &container.env {
            if key.is_empty() || key.contains(['=', '\0']) || value.contains('\0') {
                bail!("Invalid container environment variable: {key:?}");
            }
            env.retain(|entry| entry.split_once('=').map(|(name, _)| name) != Some(key.as_str()));
            env.push(format!("{key}={value}"));
        }

        // Point the container at its writable merged rootfs.
        let root = config
            .root_mut()
            .as_mut()
            .context("Base rootfs config has no root")?;
        root.set_path(directory.join("merge"));
        root.set_readonly(Some(false));

        // Let the runtime mount the writable overlay before applying other OCI mounts.
        let lower = fs::canonicalize(rootfs.join("rootfs"))
            .await
            .context("Failed to resolve overlay source")?;
        let upper = directory.join("upper");
        let work = directory.join("work");
        for path in [&lower, &upper, &work] {
            let path = path.to_str().context("Overlay path is not UTF-8")?;
            if path.contains([',', ':', '\\', '\n']) {
                bail!("Overlay path contains unsupported mount-option characters: {path}");
            }
        }
        let overlay = MountBuilder::default()
            .destination(PathBuf::from("/"))
            .source(PathBuf::from("overlay"))
            .typ("overlay")
            .options(vec![
                format!("lowerdir={}", lower.display()),
                format!("upperdir={}", upper.display()),
                format!("workdir={}", work.display()),
                "userxattr".to_owned(),
            ])
            .build()
            .context("Failed to build OCI overlay mount")?;
        config
            .mounts_mut()
            .get_or_insert_with(Vec::new)
            .insert(0, overlay);

        // Append custom bind mounts while preserving the base OCI mounts.
        for mount in &self.mounts {
            if !mount.target.is_absolute() {
                bail!(
                    "Container mount target must be absolute: {}",
                    mount.target.display()
                );
            }
            let source = fs::canonicalize(&mount.source).await.with_context(|| {
                format!("Failed to resolve mount source {}", mount.source.display())
            })?;
            let mount = MountBuilder::default()
                .source(source)
                .destination(mount.target.clone())
                .typ("bind")
                .options(vec![
                    "rbind".to_owned(),
                    "rprivate".to_owned(),
                    if mount.readonly { "ro" } else { "rw" }.to_owned(),
                ])
                .build()
                .context("Failed to build OCI bind mount")?;
            config.mounts_mut().get_or_insert_with(Vec::new).push(mount);
        }

        // Share the caller's network when enabled; otherwise create an isolated namespace.
        let linux = config.linux_mut().get_or_insert_with(Linux::default);
        if let Some(resources) = &container.resources {
            linux.set_resources(Some(resources.clone()));
        }
        let namespaces = linux.namespaces_mut().get_or_insert_with(Vec::new);
        namespaces.retain(|namespace| namespace.typ() != LinuxNamespaceType::Network);
        if !self.network {
            namespaces.push(
                LinuxNamespaceBuilder::default()
                    .typ(LinuxNamespaceType::Network)
                    .build()
                    .context("Failed to build OCI network namespace")?,
            );
        }

        // Serialize and write the container's OCI config to its bundle.
        let bytes =
            serde_json::to_vec_pretty(&config).context("Failed to serialize container config")?;
        fs::write(directory.join("bundle/config.json"), bytes)
            .await
            .context("Failed to write container config")?;

        // Create runtime state and start the container with the selected runtime.
        fs::create_dir_all(&container.runtime_state)
            .await
            .context("Failed to create runtime state directory")?;
        container
            .runtime
            .spawn(container, &directory.join("bundle"))
            .await?;
        Ok(self.container)
    }
}
