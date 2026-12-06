use std::{
    os::unix::ffi::OsStrExt,
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use oci_spec::runtime::{
    Capability, Linux, LinuxCapabilities, LinuxNamespaceBuilder, LinuxNamespaceType,
    LinuxResources, LinuxSeccomp, MountBuilder, PosixRlimit, Spec, User,
};
use sha2::{Digest, Sha256};
use tokio::fs;
use uuid::Uuid;

use crate::{rootfs::build_rootfs, runtime::Runtime};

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
    masked_paths: Vec<PathBuf>,
    readonly_paths: Vec<PathBuf>,
    apparmor: Option<String>,
    selinux: Option<String>,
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
    /// Starts with the bundled native-architecture seccomp policy inspired by
    /// Podman. It replaces any profile in the base bundle. Calling
    /// [`Self::add_cap`] also updates capability-dependent seccomp rules.
    /// Default resources impose no CPU, memory or PID cap.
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
            masked_paths: Vec::new(),
            readonly_paths: Vec::new(),
            apparmor: None,
            selinux: None,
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

    /// Grant all capabilities known to OCI, disable seccomp and allow new privileges.
    ///
    /// Requests host device nodes, an allow-all device cgroup rule, no OCI LSM
    /// labels, and no masked or read-only paths. Does not change mount options,
    /// namespaces or resource limits. This is not full Podman parity: rootless
    /// containers and inherited LSM/cgroup restrictions remain constrained by
    /// the host. Older kernels may not support every requested capability.
    ///
    /// Later `seccomp` calls re-enable filtering; later `no_new_privileges` calls
    /// override that setting. Inherited host restrictions cannot be removed.
    pub fn privileged(mut self) -> Self {
        self.container.privileged = true;
        self.container.capabilities = Some(crate::spec::all_capabilities());
        self.container.seccomp_enabled = false;
        self.container.no_new_privileges = false;
        self
    }

    /// Set the OCI process AppArmor profile; otherwise preserve the base profile.
    /// Privileged mode clears this setting regardless of call order. The profile
    /// must be available to the runtime on the host.
    pub fn apparmor(mut self, profile: impl Into<String>) -> Self {
        self.apparmor = Some(profile.into());
        self
    }

    /// Set the OCI process SELinux label; otherwise preserve the base label.
    /// Privileged mode clears this setting regardless of call order. This does
    /// not set or relabel mounts, and requires host SELinux policy support.
    pub fn selinux(mut self, label: impl Into<String>) -> Self {
        self.selinux = Some(label.into());
        self
    }

    /// Prevent exec from granting new privileges, such as through setuid binaries.
    /// Enabled by default. Disabling this cannot undo an inherited host restriction.
    pub fn no_new_privileges(mut self, enabled: bool) -> Self {
        self.container.no_new_privileges = enabled;
        self
    }

    /// Modify the bundled default OCI seccomp profile.
    ///
    /// Replace it inside the closure with `*profile = custom_profile` if needed.
    /// The resulting profile replaces any profile in the base bundle. Enforcement
    /// requires runtime and kernel seccomp support. Re-enables filtering after
    /// `privileged`, starting from the profile retained before that call.
    pub fn seccomp(mut self, configure: impl FnOnce(&mut LinuxSeccomp)) -> Self {
        self.container.seccomp_enabled = true;
        configure(&mut self.container.seccomp);
        self
    }

    /// Add a capability, for example `Capability::NetRaw`, and sync seccomp exceptions.
    ///
    /// Repeated additions are idempotent.
    ///
    /// Adds to bounding, permitted and effective sets, starting from
    /// `LinuxCapabilities::default()` on the first call. The resulting settings
    /// replace the base process capabilities. Inheritable and ambient sets are
    /// unchanged.
    ///
    /// Seccomp exceptions use the bounding set. Exact bundled capability rules
    /// are replaced; unrelated custom rules are preserved. Call `seccomp` after
    /// this method to override those decisions. Kernel and namespace restrictions
    /// still apply.
    pub fn add_cap(mut self, capability: Capability) -> Self {
        let capabilities = self
            .container
            .capabilities
            .get_or_insert_with(LinuxCapabilities::default);
        let mut bounding = capabilities.bounding().clone().unwrap_or_default();
        bounding.insert(capability);
        capabilities.set_bounding(Some(bounding));
        let mut permitted = capabilities.permitted().clone().unwrap_or_default();
        permitted.insert(capability);
        capabilities.set_permitted(Some(permitted));
        let mut effective = capabilities.effective().clone().unwrap_or_default();
        effective.insert(capability);
        capabilities.set_effective(Some(effective));
        crate::spec::apply_capabilities(&mut self.container.seccomp, capabilities);
        self
    }

    /// Remove a capability from all OCI capability sets and sync seccomp exceptions.
    ///
    /// The first capability change starts from `LinuxCapabilities::default()`,
    /// not the base bundle's capabilities. Repeated removals are idempotent.
    /// Dropping a capability does not re-enable seccomp after `privileged()`;
    /// call `seccomp()` explicitly to enable filtering again.
    pub fn drop_cap(mut self, capability: Capability) -> Self {
        let capabilities = self
            .container
            .capabilities
            .get_or_insert_with(LinuxCapabilities::default);
        let mut bounding = capabilities.bounding().clone().unwrap_or_default();
        bounding.remove(&capability);
        capabilities.set_bounding(Some(bounding));
        let mut permitted = capabilities.permitted().clone().unwrap_or_default();
        permitted.remove(&capability);
        capabilities.set_permitted(Some(permitted));
        let mut effective = capabilities.effective().clone().unwrap_or_default();
        effective.remove(&capability);
        capabilities.set_effective(Some(effective));
        let mut inheritable = capabilities.inheritable().clone().unwrap_or_default();
        inheritable.remove(&capability);
        capabilities.set_inheritable(Some(inheritable));
        let mut ambient = capabilities.ambient().clone().unwrap_or_default();
        ambient.remove(&capability);
        capabilities.set_ambient(Some(ambient));
        crate::spec::apply_capabilities(&mut self.container.seccomp, capabilities);
        self
    }

    /// Modify the default OCI resource settings, which impose no CPU, memory or PID cap.
    ///
    /// Enforcement requires host controller support and cgroup delegation.
    /// Replaces base resource settings, except device rules are preserved when
    /// `devices` is unset. Set `devices` to an empty list to explicitly clear them.
    pub fn resources(mut self, configure: impl FnOnce(&mut LinuxResources)) -> Self {
        configure(&mut self.container.resources);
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

    /// Mask a path inside the container, preserving paths already in the base bundle.
    ///
    /// The path must be UTF-8, absolute, not `/`, and contain no `..` or NUL.
    /// Validation occurs at spawn. Duplicate paths are ignored.
    pub fn mask_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.masked_paths.push(path.into());
        self
    }

    /// Make a path read-only inside the container, preserving base bundle paths.
    ///
    /// The path must be UTF-8, absolute, not `/`, and contain no `..` or NUL.
    /// Validation occurs at spawn. Duplicate paths are ignored.
    pub fn readonly_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.readonly_paths.push(path.into());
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
        for path in self.masked_paths.iter().chain(&self.readonly_paths) {
            if !path.is_absolute()
                || path
                    .components()
                    .any(|component| component == Component::ParentDir)
                || path.as_os_str().as_bytes().contains(&0)
                || path.to_str().is_none()
                || path == Path::new("/")
            {
                bail!("Invalid restricted container path: {}", path.display());
            }
        }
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
        if let Some(capabilities) = &container.capabilities {
            process.set_capabilities(Some(capabilities.clone()));
        }
        if let Some(rlimits) = &container.rlimits {
            process.set_rlimits(Some(rlimits.clone()));
        }
        if container.privileged {
            process.set_apparmor_profile(None);
            process.set_selinux_label(None);
        } else {
            if let Some(profile) = self.apparmor {
                process.set_apparmor_profile(Some(profile));
            }
            if let Some(label) = self.selinux {
                process.set_selinux_label(Some(label));
            }
        }
        process.set_terminal(Some(false));
        process.set_no_new_privileges(Some(container.no_new_privileges));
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

        if !self.masked_paths.is_empty() {
            let paths = linux.masked_paths_mut().get_or_insert_with(Vec::new);
            for path in &self.masked_paths {
                let path = path.to_str().context("Restricted path is not UTF-8")?;
                if !paths.iter().any(|existing| existing == path) {
                    paths.push(path.to_owned());
                }
            }
        }
        if !self.readonly_paths.is_empty() {
            let paths = linux.readonly_paths_mut().get_or_insert_with(Vec::new);
            for path in &self.readonly_paths {
                let path = path.to_str().context("Restricted path is not UTF-8")?;
                if !paths.iter().any(|existing| existing == path) {
                    paths.push(path.to_owned());
                }
            }
        }
        if container.resources.devices().is_none() {
            let devices = linux
                .resources()
                .as_ref()
                .and_then(|resources| resources.devices().clone());
            container.resources.set_devices(devices);
        }
        linux.set_resources(Some(container.resources.clone()));
        linux.set_seccomp(container.seccomp_enabled.then(|| container.seccomp.clone()));
        if container.privileged {
            linux.set_mount_label(None);
            linux.set_masked_paths(None);
            linux.set_readonly_paths(None);
            linux.set_devices(Some(crate::spec::host_devices().await?));
            let allow = oci_spec::runtime::LinuxDeviceCgroupBuilder::default()
                .allow(true)
                .access("rwm")
                .build()
                .context("Failed to configure privileged device access")?;
            container.resources.set_devices(Some(vec![allow]));
            linux.set_resources(Some(container.resources.clone()));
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
