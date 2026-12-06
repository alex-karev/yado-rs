use anyhow::{Result, ensure};
use tokio::fs;
use yado_rs::{ContainerBuilder, ContainerSource, cleanup};

// Spawn an Alpine container, execute commands and await its Drop-triggered cleanup.
#[tokio::test]
#[ignore = "requires buildah, umoci, crun, overlay mount permissions, and network access"]
async fn runs_commands_in_alpine_container() -> Result<()> {
    let mut temp = tempfile::tempdir()?;
    let storage = temp.path().join("containers");
    let runtime_state = temp.path().join("runtime");

    // Preserve files on failure rather than letting TempDir delete a mounted rootfs.
    temp.disable_cleanup(true);
    let container = ContainerBuilder::new(ContainerSource::Image(
        "docker.io/library/alpine:3.22".into(),
    ))
    .runtime_state(&runtime_state)
    .storage_path(&storage)
    .spawn()
    .await?;

    let result: Result<()> = async {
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
        Ok(())
    }
    .await;

    drop(container);
    cleanup().await?;
    temp.disable_cleanup(false);

    result?;
    let mut entries = fs::read_dir(&storage).await?;
    let cache = entries.next_entry().await?.expect("Missing base cache");
    assert_eq!(cache.file_name(), "base");
    assert!(entries.next_entry().await?.is_none());
    Ok(())
}
