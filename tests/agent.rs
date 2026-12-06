use anyhow::Result;
use tokio::fs;
use yado_rs::{AgentBuilder, cleanup, rootfs};

// Spawn an Alpine agent, execute a command and await its Drop-triggered cleanup.
#[tokio::test]
#[ignore = "requires buildah, umoci, crun, overlay mount permissions, and network access"]
async fn runs_command_in_alpine_agent() -> Result<()> {
    let mut temp = tempfile::tempdir()?;
    let base = temp.path().join("base");
    let storage = temp.path().join("containers");
    let runtime_state = temp.path().join("runtime");

    rootfs::build(
        rootfs::Source::Image("docker.io/library/alpine:3.22".into()),
        &base,
    )
    .await?;

    // Preserve files on failure rather than letting TempDir delete a mounted rootfs.
    temp.disable_cleanup(true);
    let agent = AgentBuilder::new(&storage, &runtime_state, &base)
        .spawn()
        .await?;
    let result = agent
        .cmd(["/bin/sh", "-c", "printf 'hello from alpine'"])
        .await;
    drop(agent);
    cleanup().await?;
    temp.disable_cleanup(false);

    let output = result?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8(output.stdout)?, "hello from alpine");
    assert!(fs::read_dir(&storage).await?.next_entry().await?.is_none());
    Ok(())
}
