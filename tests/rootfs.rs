use std::fs;
use yado_rs::{RootfsSource, build_rootfs};

// Build Alpine with curl and verify the unpacked bundle contents.
#[test]
#[ignore = "requires buildah, umoci, rootless container setup, and network access"]
fn builds_alpine_with_curl() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let context = temp.path().join("context");
    fs::create_dir(&context)?;
    let dockerfile = context.join("Dockerfile");
    fs::write(
        &dockerfile,
        "FROM docker.io/library/alpine:3.22\nRUN apk add --no-cache curl\nCMD [\"curl\", \"--version\"]\n",
    )?;
    let output = temp.path().join("bundle");

    build_rootfs(RootfsSource::Build(dockerfile), &output)?;

    assert!(output.join("config.json").is_file());
    assert!(output.join("rootfs/etc/alpine-release").is_file());
    assert!(output.join("rootfs/usr/bin/curl").is_file());
    assert!(
        !fs::read_to_string(output.join(".image_id"))?
            .trim()
            .is_empty()
    );
    Ok(())
}

// Pull Alpine by image name and verify the unpacked bundle contents.
#[test]
#[ignore = "requires buildah, umoci, rootless container setup, and network access"]
fn unpacks_alpine_image() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let output = temp.path().join("bundle");

    build_rootfs(
        RootfsSource::Image("docker.io/library/alpine:3.22".into()),
        &output,
    )?;

    assert!(output.join("config.json").is_file());
    assert!(output.join("rootfs/etc/alpine-release").is_file());
    assert!(output.join("rootfs/bin/busybox").is_file());
    assert!(
        !fs::read_to_string(output.join(".image_id"))?
            .trim()
            .is_empty()
    );
    Ok(())
}
