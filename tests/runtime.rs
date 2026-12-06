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
use yado_rs::{Container, ContainerBuilder, ContainerSource, runtime::Runtime};

struct MockRuntime {
    destroyed: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Runtime for MockRuntime {
    fn new(_path: impl Into<String>) -> Self {
        Self {
            destroyed: Arc::new(AtomicUsize::new(0)),
        }
    }

    async fn spawn(&self, container: &Container, bundle: &Path) -> Result<()> {
        ensure!(container.id().is_some());
        ensure!(container.runtime_state().ends_with("state"));
        ensure!(container.storage_path().ends_with("storage"));
        ensure!(container.user() == Some((10, 20)));
        ensure!(container.cwd() == Some(Path::new("/tmp")));
        ensure!(container.env().get("FOO").map(String::as_str) == Some("bar"));
        ensure!(tokio::fs::try_exists(bundle.join("config.json")).await?);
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
    let mut container = ContainerBuilder::new(ContainerSource::Rootfs(base))
        .runtime_state(temp.path().join("state"))
        .storage_path(temp.path().join("storage"))
        .user(10, 20)
        .cwd("/tmp")
        .env("FOO", "bar")
        .runtime(MockRuntime {
            destroyed: destroyed.clone(),
        })
        .spawn()
        .await?;
    assert_eq!(container.exec(["hello"]).await?.stdout, b"mock");
    container.destroy().await?;
    drop(container);
    assert_eq!(destroyed.load(Ordering::SeqCst), 1);
    Ok(())
}
