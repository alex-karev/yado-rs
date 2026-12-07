use std::time::Duration;

use anyhow::Result;
use tokio::time::sleep;
use yado_rs::{
    ContainerBuilder, ContainerSource, build_rootfs, cleanup,
    runtime::{Crun, Runc, Runtime, Youki},
};

#[tokio::test]
#[ignore = "requires buildah, umoci, crun, overlay permissions and network access"]
async fn crun_rejects_exec_after_stop() -> Result<()> {
    check(Crun::default()).await
}

#[tokio::test]
#[ignore = "requires buildah, umoci, runc, overlay permissions and network access"]
async fn runc_rejects_exec_after_stop() -> Result<()> {
    check(Runc::default()).await
}

#[tokio::test]
#[ignore = "requires buildah, umoci, youki, overlay permissions and network access"]
async fn youki_rejects_exec_after_stop() -> Result<()> {
    check(Youki::default()).await
}

async fn check(runtime: impl Runtime + 'static) -> Result<()> {
    let runtime_name = std::any::type_name_of_val(&runtime)
        .rsplit("::")
        .next()
        .unwrap()
        .to_ascii_lowercase();
    let mut temp = tempfile::tempdir()?;
    temp.disable_cleanup(true);
    let rootfs = build_rootfs(
        ContainerSource::Image("docker.io/library/alpine:3.22".into()),
        temp.path().join("bundle"),
    )
    .await?;
    let container = ContainerBuilder::new(rootfs)
        .runtime(runtime)
        .runtime_state(temp.path().join("state"))
        .storage_path(temp.path().join("storage"))
        .spawn()
        .await?;

    let id = container.id().unwrap().to_owned();
    let result: Result<()> = async {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let output = tokio::process::Command::new(&runtime_name)
                    .arg("--root")
                    .arg(temp.path().join("state"))
                    .arg("state")
                    .arg(&id)
                    .output()
                    .await?;
                anyhow::ensure!(
                    output.status.success(),
                    "State query failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let state: serde_json::Value = serde_json::from_slice(&output.stdout)?;
                if state["status"] == "stopped" {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        anyhow::ensure!(
            !container.is_running().await?,
            "Stopped container should not be running"
        );
        let error = container
            .exec(["/bin/echo", "hello"])
            .await
            .expect_err("exec on a stopped container must return an error");
        println!("exec error: {error:#}");
        assert_eq!(error.to_string(), format!("Container {id} is not running"));
        Ok(())
    }
    .await;
    drop(container);
    cleanup().await?;
    temp.disable_cleanup(false);
    result
}
