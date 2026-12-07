#![cfg(feature = "sftp")]

use std::sync::Arc;

use anyhow::{Result, ensure};
use tokio::fs;
use yado_rs::{ContainerBuilder, ContainerSource, build_rootfs, cleanup};

#[tokio::test]
#[ignore = "requires buildah, umoci, crun, overlay mount permissions, and network access"]
async fn sftp_filesystem_in_alpine_container() -> Result<()> {
    let mut temp = tempfile::tempdir()?;
    temp.disable_cleanup(true);
    let context = temp.path().join("context");
    fs::create_dir(&context).await?;
    let dockerfile = context.join("Dockerfile");
    fs::write(
        &dockerfile,
        "FROM docker.io/library/alpine:3.22\nRUN apk add --no-cache openssh-sftp-server\n",
    )
    .await?;
    let rootfs = build_rootfs(
        ContainerSource::Build(dockerfile),
        temp.path().join("bundle"),
    )
    .await?;
    let container = Arc::new(
        ContainerBuilder::new(rootfs)
            .keep_alive()
            .runtime_state(temp.path().join("state"))
            .storage_path(temp.path().join("storage"))
            .spawn()
            .await?,
    );

    let result: Result<()> = async {
        let session = container.sftp("/usr/lib/ssh/sftp-server").await?;
        let mut fs = session.fs();
        fs.create_dir("/tmp/sftp-test").await?;
        let data = b"hello\0sftp\xff";
        fs.write("/tmp/sftp-test/file", data).await?;
        ensure!(&fs.read("/tmp/sftp-test/file").await?[..] == data);
        fs.rename("/tmp/sftp-test/file", "/tmp/sftp-test/renamed")
            .await?;
        ensure!(&fs.read("/tmp/sftp-test/renamed").await?[..] == data);
        fs.remove_file("/tmp/sftp-test/renamed").await?;
        ensure!(fs.read("/tmp/sftp-test/renamed").await.is_err());
        fs.remove_dir("/tmp/sftp-test").await?;
        drop(fs);
        session.close().await?;
        Ok(())
    }
    .await;

    drop(container);
    let cleanup_result = cleanup().await;
    if result.is_ok() && cleanup_result.is_ok() {
        temp.disable_cleanup(false);
    }
    result?;
    cleanup_result?;
    Ok(())
}
