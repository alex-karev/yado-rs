use tokio::fs;
use yado_rs::{ContainerSource, build_rootfs};

#[tokio::test]
async fn returns_existing_rootfs_without_inspecting_it() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let output = temp.path().join("unused");
    let existing = std::path::PathBuf::from("relative/existing-bundle");
    assert_eq!(
        build_rootfs(ContainerSource::Rootfs(existing.clone()), &output).await?,
        existing
    );
    assert!(!fs::try_exists(output).await?);
    Ok(())
}

// Build Alpine with curl and verify the unpacked bundle contents.
#[tokio::test]
#[ignore = "requires buildah, umoci, rootless container setup, and network access"]
async fn builds_alpine_with_curl() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let context = temp.path().join("context");
    fs::create_dir(&context).await?;
    let dockerfile = context.join("Dockerfile");
    fs::write(
        &dockerfile,
        "FROM docker.io/library/alpine:3.22\nRUN apk add --no-cache curl\nCMD [\"curl\", \"--version\"]\n",
    ).await?;
    let output = temp.path().join("bundle");

    assert_eq!(
        build_rootfs(ContainerSource::Build(dockerfile), &output).await?,
        output
    );

    assert!(fs::try_exists(output.join("config.json")).await?);
    assert!(fs::try_exists(output.join("rootfs/etc/alpine-release")).await?);
    assert!(fs::try_exists(output.join("rootfs/usr/bin/curl")).await?);
    assert!(
        !fs::read_to_string(output.join(".image_id"))
            .await?
            .trim()
            .is_empty()
    );
    Ok(())
}

// Pull Alpine by image name and verify the unpacked bundle contents.
#[tokio::test]
#[ignore = "requires buildah, umoci, rootless container setup, and network access"]
async fn unpacks_alpine_image() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let output = temp.path().join("bundle");

    assert_eq!(
        build_rootfs(
            ContainerSource::Image("docker.io/library/alpine:3.22".into()),
            &output,
        )
        .await?,
        output
    );

    assert!(fs::try_exists(output.join("config.json")).await?);
    assert!(fs::try_exists(output.join("rootfs/etc/alpine-release")).await?);
    assert!(fs::try_exists(output.join("rootfs/bin/busybox")).await?);
    assert!(
        !fs::read_to_string(output.join(".image_id"))
            .await?
            .trim()
            .is_empty()
    );
    Ok(())
}
