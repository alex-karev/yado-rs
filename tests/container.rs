use anyhow::{Result, ensure};
use tokio::fs;
use yado_rs::{
    ContainerBuilder, ContainerSource, build_rootfs, cleanup,
    runtime::{Crun, Runc, Runtime, Youki},
};

#[tokio::test]
#[ignore = "requires buildah, umoci, crun, overlay mount permissions, and network access"]
async fn crun_executes_commands() -> Result<()> {
    runs_commands_in_alpine_container(Crun::default(), false).await
}

#[tokio::test]
#[ignore = "requires buildah, umoci, runc, overlay mount permissions, and network access"]
async fn runc_executes_commands() -> Result<()> {
    runs_commands_in_alpine_container(Runc::default(), false).await
}

#[tokio::test]
#[ignore = "requires buildah, umoci, youki, overlay mount permissions, and network access"]
async fn youki_executes_commands() -> Result<()> {
    runs_commands_in_alpine_container(Youki::default(), false).await
}

#[tokio::test]
#[ignore = "requires buildah, umoci, crun, systemd user manager, cgroup delegation, overlay permissions, and network"]
async fn crun_systemd_executes_commands() -> Result<()> {
    runs_commands_in_alpine_container(Crun::default(), true).await
}

#[tokio::test]
#[ignore = "requires buildah, umoci, runc, systemd user manager, cgroup delegation, overlay permissions, and network"]
async fn runc_systemd_executes_commands() -> Result<()> {
    runs_commands_in_alpine_container(Runc::default(), true).await
}

#[tokio::test]
#[ignore = "requires buildah, umoci, youki, systemd user manager, cgroup delegation, overlay permissions, and network"]
async fn youki_systemd_executes_commands() -> Result<()> {
    runs_commands_in_alpine_container(Youki::default(), true).await
}

// Exercise the same exec and Drop cleanup behavior with each runtime.
async fn runs_commands_in_alpine_container(
    runtime: impl Runtime + 'static,
    systemd: bool,
) -> Result<()> {
    let runtime_name = std::any::type_name_of_val(&runtime)
        .rsplit("::")
        .next()
        .unwrap()
        .to_ascii_lowercase();
    let mut temp = tempfile::tempdir()?;
    let storage = temp.path().join("containers");
    let runtime_state = temp.path().join("runtime");

    // Preserve files on failure rather than letting TempDir delete a mounted rootfs.
    temp.disable_cleanup(true);
    let rootfs = build_rootfs(
        ContainerSource::Image("docker.io/library/alpine:3.22".into()),
        temp.path().join("bundle"),
    )
    .await?;
    let container = ContainerBuilder::new(rootfs)
        .runtime(runtime)
        .keep_alive()
        .systemd(systemd)
        .runtime_state(&runtime_state)
        .storage_path(&storage)
        .spawn()
        .await?;

    let result: Result<()> = async {
        ensure!(container.is_running().await?, "Container should be running");
        if systemd {
            let state = tokio::process::Command::new(&runtime_name)
                .arg("--root")
                .arg(&runtime_state)
                .arg("--systemd-cgroup")
                .arg("state")
                .arg(container.id().unwrap())
                .output()
                .await?;
            ensure!(
                state.status.success(),
                "Could not inspect runtime state: {}",
                String::from_utf8_lossy(&state.stderr)
            );
            let state: serde_json::Value = serde_json::from_slice(&state.stdout)?;
            let pid = state["pid"]
                .as_u64()
                .ok_or_else(|| anyhow::anyhow!("Missing init PID"))?;
            let cgroup = fs::read_to_string(format!("/proc/{pid}/cgroup")).await?;
            println!("Init cgroup: {}", cgroup.trim());
            ensure!(
                cgroup.contains(container.id().unwrap()) && cgroup.contains(".scope"),
                "Container init is not in its systemd scope: {}",
                cgroup.trim()
            );
            let output = container.exec(["/bin/cat", "/proc/self/cgroup"]).await?;
            ensure!(
                output.status.success(),
                "Failed to inspect container cgroup: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let exec_cgroup = String::from_utf8(output.stdout)?;
            println!("Exec cgroup: {}", exec_cgroup.trim());
            ensure!(
                exec_cgroup.trim() == cgroup.trim(),
                "Exec process is outside the init cgroup: init={}, exec={}",
                cgroup.trim(),
                exec_cgroup.trim()
            );
        }
        let output = container.exec(["/bin/sh", "-c", "exit 255"]).await?;
        ensure!(
            output.status.code() == Some(255),
            "Incorrect command exit status: {}",
            output.status
        );
        let output = container
            .exec([
                "/bin/sh",
                "-c",
                "printf 'hello from alpine' > /tmp/yado-test",
            ])
            .await?;
        ensure!(
            output.status.success(),
            "Command failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        // A second exec uses the same running container and its writable filesystem.
        let output = container.exec(["/bin/cat", "/tmp/yado-test"]).await?;
        ensure!(
            output.status.success(),
            "Command failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        ensure!(
            output.stdout == b"hello from alpine",
            "Unexpected command output"
        );
        let bytes: Vec<u8> = (0..1_000_000).map(|i| i as u8).collect();
        container.write_file("/tmp/yado ' file", &bytes).await?;
        ensure!(container.read_file("/tmp/yado ' file").await? == bytes);
        container.write_file("/tmp/yado ' file", b"").await?;
        ensure!(container.read_file("/tmp/yado ' file").await?.is_empty());
        ensure!(container.read_file("/tmp/yado-missing-file").await.is_err());
        ensure!(
            container
                .write_file("/missing-dir/file", &bytes)
                .await
                .is_err()
        );
        Ok(())
    }
    .await;

    drop(container);
    cleanup().await?;
    temp.disable_cleanup(false);

    result?;
    let mut entries = fs::read_dir(&storage).await?;
    assert!(entries.next_entry().await?.is_none());
    Ok(())
}
