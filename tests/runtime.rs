use std::{
    ffi::OsString,
    os::unix::process::ExitStatusExt,
    path::Path,
    process::{ExitStatus, Output},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use anyhow::{Result, ensure};
use yado_rs::{Container, ContainerBuilder, runtime::Runtime};

struct MockRuntime {
    destroyed: Arc<AtomicUsize>,
    expected_args: Option<Vec<String>>,
}

#[async_trait::async_trait]
impl Runtime for MockRuntime {
    fn name(&self) -> &str {
        "mock"
    }

    fn new(_path: impl Into<String>) -> Self {
        Self {
            destroyed: Arc::new(AtomicUsize::new(0)),
            expected_args: None,
        }
    }

    async fn spawn(&self, container: &Container, bundle: &Path) -> Result<()> {
        ensure!(container.id().is_some());
        ensure!(container.runtime_state().ends_with("state"));
        ensure!(
            container
                .storage_path()
                .file_name()
                .is_some_and(|name| Some(name) == container.id().map(std::ffi::OsStr::new))
        );
        ensure!(
            container
                .storage_path()
                .parent()
                .is_some_and(|parent| parent.ends_with("storage"))
        );
        ensure!(container.user() == Some((10, 20)));
        ensure!(container.cwd() == Some(Path::new("/tmp")));
        ensure!(container.env().get("FOO").map(String::as_str) == Some("bar"));
        let bytes = tokio::fs::read(bundle.join("config.json")).await?;
        ensure!(
            serde_json::from_slice::<serde_json::Value>(&bytes)?
                == serde_json::to_value(container.config())?,
            "Container config does not match the generated bundle"
        );
        if let Some(expected) = &self.expected_args {
            let config: oci_spec::runtime::Spec = serde_json::from_slice(&bytes)?;
            ensure!(
                config
                    .process()
                    .as_ref()
                    .and_then(|process| process.args().as_ref())
                    == Some(expected)
            );
        }
        Ok(())
    }

    async fn exec(&self, _container: &Container, args: Vec<OsString>) -> Result<Output> {
        ensure!(args == [OsString::from("hello")]);
        Ok(Output {
            status: ExitStatus::from_raw(0),
            stdout: b"mock".to_vec(),
            stderr: Vec::new(),
        })
    }

    async fn destroy(&self, container: &Container, id: &str) -> Result<()> {
        ensure!(container.id() == Some(id));
        self.destroyed.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn transport(&self, _container: &Container) -> Result<Vec<OsString>> {
        Ok(vec!["mock".into(), "-c".into()])
    }
}

#[tokio::test]
async fn external_runtime_can_manage_container() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let base = temp.path().join("base");
    tokio::fs::create_dir_all(base.join("rootfs")).await?;
    tokio::fs::write(
        base.join("config.json"),
        serde_json::to_vec(&oci_spec::runtime::Spec::default())?,
    )
    .await?;
    let destroyed = Arc::new(AtomicUsize::new(0));
    let mut container = ContainerBuilder::new(base)
        .runtime_state(temp.path().join("state"))
        .storage_path(temp.path().join("storage"))
        .user(10, 20)
        .cwd("/tmp")
        .env("FOO", "bar")
        .runtime(MockRuntime {
            destroyed: destroyed.clone(),
            expected_args: None,
        })
        .spawn()
        .await?;
    assert_eq!(container.exec(["hello"]).await?.stdout, b"mock");
    container.destroy().await?;
    drop(container);
    assert_eq!(destroyed.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn seccomp_override_is_applied_to_oci_config() -> Result<()> {
    use oci_spec::runtime::{LinuxSeccompAction, LinuxSeccompBuilder, LinuxSyscallBuilder};
    use yado_rs::spec::ContainerSeccomp;

    let temp = tempfile::tempdir()?;
    let base = temp.path().join("base");
    tokio::fs::create_dir_all(base.join("rootfs")).await?;
    let mut config = serde_json::to_value(oci_spec::runtime::Spec::default())?;
    config["linux"]["seccomp"] = serde_json::json!({"defaultAction": "SCMP_ACT_KILL"});
    tokio::fs::write(base.join("config.json"), serde_json::to_vec(&config)?).await?;
    let profile = LinuxSeccompBuilder::default()
        .default_action(LinuxSeccompAction::ScmpActAllow)
        .syscalls(vec![
            LinuxSyscallBuilder::default()
                .names(vec!["ptrace".to_owned()])
                .action(LinuxSeccompAction::ScmpActErrno)
                .errno_ret(1u32)
                .build()?,
        ])
        .build()?;
    let profile_path = temp.path().join("seccomp.json");
    tokio::fs::write(&profile_path, serde_json::to_vec(&profile)?).await?;
    let mut container = ContainerBuilder::new(base)
        .runtime_state(temp.path().join("state"))
        .storage_path(temp.path().join("storage"))
        .user(10, 20)
        .cwd("/tmp")
        .env("FOO", "bar")
        .override_seccomp(ContainerSeccomp::load(&profile_path).await?)?
        .seccomp(ContainerSeccomp::from(&profile)?)?
        .runtime(MockRuntime::new("unused"))
        .spawn()
        .await?;
    assert_eq!(
        container
            .config()
            .linux()
            .as_ref()
            .unwrap()
            .seccomp()
            .as_ref(),
        Some(&profile)
    );
    container.destroy().await?;
    Ok(())
}

#[tokio::test]
async fn limits_are_applied_to_oci_config() -> Result<()> {
    use oci_spec::runtime::{LinuxResources, PosixRlimit};
    use yado_rs::spec::{ContainerResources, ContainerRlimits};

    let temp = tempfile::tempdir()?;
    let base = temp.path().join("base");
    tokio::fs::create_dir_all(base.join("rootfs")).await?;
    tokio::fs::write(
        base.join("config.json"),
        serde_json::to_vec(&oci_spec::runtime::Spec::default())?,
    )
    .await?;
    let resources: LinuxResources = serde_json::from_value(serde_json::json!({
        "memory": { "limit": 268435456 },
        "cpu": { "quota": 50000, "period": 100000 },
        "pids": { "limit": 64 }
    }))?;
    let nofile: PosixRlimit = serde_json::from_value(serde_json::json!({
        "type": "RLIMIT_NOFILE", "soft": 512, "hard": 1024
    }))?;
    for rlimits in [vec![nofile], vec![]] {
        let mut container = ContainerBuilder::new(base.clone())
            .runtime_state(temp.path().join("state"))
            .storage_path(temp.path().join("storage"))
            .user(10, 20)
            .cwd("/tmp")
            .env("FOO", "bar")
            .resources(ContainerResources::from(&resources)?)
            .rlimits(ContainerRlimits::from(&rlimits)?)
            .runtime(MockRuntime::new("unused"))
            .spawn()
            .await?;
        let mut expected = resources.clone();
        expected.set_devices(Some(vec![])); // Preserved from the base OCI config.
        assert_eq!(
            container
                .config()
                .linux()
                .as_ref()
                .unwrap()
                .resources()
                .as_ref(),
            Some(&expected)
        );
        assert_eq!(
            container
                .config()
                .process()
                .as_ref()
                .unwrap()
                .rlimits()
                .as_deref(),
            Some(rlimits.as_slice())
        );
        container.destroy().await?;
    }
    Ok(())
}

#[tokio::test]
async fn startup_command_preserves_image_or_uses_last_override() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let base = temp.path().join("base");
    tokio::fs::create_dir_all(base.join("rootfs")).await?;
    let mut config = serde_json::to_value(oci_spec::runtime::Spec::default())?;
    config["process"]["args"] = serde_json::json!(["/image-entrypoint", "serve"]);
    tokio::fs::write(base.join("config.json"), serde_json::to_vec(&config)?).await?;
    let image = vec!["/image-entrypoint", "serve"];
    let shell = vec!["/bin/sh", "-c", "echo custom"];
    let sleep = vec!["/bin/sh", "-c", "exec /bin/sleep infinity"];
    for (index, expected) in [image, shell.clone(), sleep.clone(), shell, sleep]
        .into_iter()
        .enumerate()
    {
        let builder = ContainerBuilder::new(base.clone())
            .runtime_state(temp.path().join("state"))
            .storage_path(temp.path().join("storage"))
            .user(10, 20)
            .cwd("/tmp")
            .env("FOO", "bar");
        let builder = match index {
            0 => builder,
            1 => builder.command("echo custom"),
            2 => builder.keep_alive(),
            3 => builder.keep_alive().command("echo custom"),
            _ => builder.command("echo custom").keep_alive(),
        };
        let mut container = builder
            .runtime(MockRuntime {
                destroyed: Arc::new(AtomicUsize::new(0)),
                expected_args: Some(expected.into_iter().map(String::from).collect()),
            })
            .spawn()
            .await?;
        container.destroy().await?;
    }
    Ok(())
}
