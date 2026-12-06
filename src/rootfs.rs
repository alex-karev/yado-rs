use std::{
    path::{Path, PathBuf},
    process::Stdio,
};

use anyhow::{Context, Result, bail};
use log::debug;
use tokio::{fs, process::Command};

use crate::container::ContainerSource;

/// Build a rootfs from a Dockerfile or named image, or return an existing bundle path.
///
/// `Rootfs` returns its path unchanged without inspecting it or the output path.
/// For other sources, returns the absolute output path.
/// Do not prepare or replace the same output concurrently, or while containers use it.
///
/// The Dockerfile's parent is the build context.
/// Uses `buildah` and `umoci` from PATH unless `YADO_BUILDAH_PATH` or
/// `YADO_UMOCI_PATH` overrides the corresponding executable. Unpacking replaces the output directory
/// with a rootless OCI bundle containing `config.json` and `rootfs/`.
/// Unpacking is skipped when `output/.image_id` matches the local image ID.
/// Set `YADO_SKIP_ROOTFS_CHECK=1` to reuse complete output without building or pulling.
/// Requires a Tokio runtime with process I/O enabled.
pub async fn build_rootfs(source: ContainerSource, output: impl AsRef<Path>) -> Result<PathBuf> {
    let source = match source {
        ContainerSource::Rootfs(path) => return Ok(path),
        source => source,
    };
    let output = std::path::absolute(output.as_ref())?;
    if skip_check(&output).await {
        return Ok(output);
    }
    let parent = output.parent().context("Output has no parent directory")?;
    fs::create_dir_all(parent)
        .await
        .context("Failed to create output parent directory")?;
    let previous_id = check_id(&output).await?;

    match source {
        ContainerSource::Build(dockerfile) => {
            from_dockerfile(&dockerfile, &output, previous_id.as_deref()).await
        }
        ContainerSource::Image(name) => from_image(&name, &output, previous_id.as_deref()).await,
        ContainerSource::Rootfs(_) => unreachable!("existing rootfs returned above"),
    }?;
    Ok(output)
}

// Skip build/pull only when enabled by the environment and the rootfs output is complete.
async fn skip_check(output: &Path) -> bool {
    if !std::env::var("YADO_SKIP_ROOTFS_CHECK").is_ok_and(|value| value == "1") {
        return false;
    }

    if fs::try_exists(output.join(".image_id"))
        .await
        .unwrap_or(false)
        && fs::try_exists(output.join("config.json"))
            .await
            .unwrap_or(false)
        && fs::try_exists(output.join("rootfs")).await.unwrap_or(false)
    {
        debug!(
            "Reusing rootfs at {}; skipping build/pull checks",
            output.display()
        );
        return true;
    }

    debug!(
        "Rootfs at {} is corrupted or missing; continuing with build/pull checks",
        output.display()
    );
    false
}

// Build a Dockerfile and refresh the runtime bundle when its image ID changes.
async fn from_dockerfile(
    dockerfile: &Path,
    output: &Path,
    previous_id: Option<&str>,
) -> Result<()> {
    let dockerfile = fs::canonicalize(dockerfile)
        .await
        .context("Failed to resolve Dockerfile path")?;
    if !fs::metadata(&dockerfile).await?.is_file() {
        bail!("Dockerfile is not a file: {}", dockerfile.display());
    }

    let image_id = build_image(&dockerfile).await?;
    if previous_id != Some(image_id.as_str()) {
        debug!(
            "Built image ID changed from {previous_id:?} to {image_id}; rebuilding runtime bundle"
        );
        unpack(&image_id, output).await?;
        debug!(
            "Successfully unpacked image {image_id} to {}",
            output.display()
        );
    } else {
        debug!("Built image ID unchanged ({image_id}); skipping unpack");
    }
    Ok(())
}

// Pull a named image and refresh the runtime bundle when its image ID changes.
async fn from_image(name: &str, output: &Path, previous_id: Option<&str>) -> Result<()> {
    let image_id = pull(name).await?;
    if previous_id == Some(image_id.as_str()) {
        debug!("Image ID for {name} unchanged ({image_id}); skipping unpack");
        return Ok(());
    }
    debug!("Image ID for {name} changed or missing; unpacking image");
    unpack(&image_id, output).await?;
    debug!(
        "Successfully unpacked image {image_id} to {}",
        output.display()
    );
    Ok(())
}

// Read the unpacked image ID, returning None when the marker does not exist.
async fn check_id(output: &Path) -> Result<Option<String>> {
    let id = match fs::read_to_string(output.join(".image_id")).await {
        Ok(id) => id,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("Failed to read bundle image ID"),
    };
    let id = id.trim();
    debug!("Image in {} found with ID {id}", output.display());
    Ok(Some(id.to_owned()))
}

// Create a Buildah command using the executable override or PATH default.
fn buildah_command() -> Command {
    let mut command =
        Command::new(std::env::var_os("YADO_BUILDAH_PATH").unwrap_or_else(|| "buildah".into()));
    command.kill_on_drop(true);
    command
}

// Create an umoci command using the executable override or PATH default.
fn umoci_command() -> Command {
    let mut command =
        Command::new(std::env::var_os("YADO_UMOCI_PATH").unwrap_or_else(|| "umoci".into()));
    command.kill_on_drop(true);
    command
}

// Pull an image by name and return the image ID printed to stdout.
async fn pull(name: &str) -> Result<String> {
    let result = buildah_command()
        .args(["pull", "--policy=missing", "--", name])
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .await
        .context("Failed to start Buildah pull")?;
    if !result.status.success() {
        bail!("Buildah pull failed ({}): {name}", result.status);
    }
    let image_id = String::from_utf8(result.stdout).context("Image ID is not UTF-8")?;
    let image_id = image_id.trim().trim_start_matches("sha256:");
    if image_id.is_empty() {
        bail!("Buildah returned an empty image ID");
    }
    debug!("Image {name} pulled with ID {image_id}");
    Ok(image_id.to_owned())
}

// Build with cached layers and return the resulting image ID.
async fn build_image(dockerfile: &Path) -> Result<String> {
    let dockerfile = fs::canonicalize(dockerfile)
        .await
        .context("Failed to resolve Dockerfile path")?;
    if !fs::metadata(&dockerfile).await?.is_file() {
        bail!("Dockerfile is not a file: {}", dockerfile.display());
    }
    let context = dockerfile.parent().context("Dockerfile has no parent")?;
    let image = tempfile::tempdir().context("Failed to create image staging directory")?;
    let iidfile = image.path().join("image-id");
    run(buildah_command()
        .arg("build")
        .arg("--layers")
        .arg("--pull=missing")
        .arg("--iidfile")
        .arg(&iidfile)
        .arg("--file")
        .arg(&dockerfile)
        .arg(context))
    .await?;
    let image_id = fs::read_to_string(iidfile)
        .await
        .context("Failed to read image ID")?;
    let image_id = image_id.trim().trim_start_matches("sha256:");
    if image_id.is_empty() {
        bail!("Buildah returned an empty image ID");
    }
    Ok(image_id.to_owned())
}

// Wipe the output directory and unpack a rootless OCI bundle directly there.
async fn unpack(image_id: &str, output: &Path) -> Result<()> {
    let image = tempfile::tempdir().context("Failed to create image staging directory")?;
    let layout = image.path().join("image");
    let mut destination = std::ffi::OsString::from("oci:");
    destination.push(&layout);
    destination.push(":latest");
    run(buildah_command().arg("push").arg(image_id).arg(destination)).await?;

    // Umoci requires a nonexistent destination and recreates it during unpacking.
    match fs::remove_dir_all(output).await {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("Failed to wipe output directory"),
    }
    let mut image_ref = layout.into_os_string();
    image_ref.push(":latest");
    run(umoci_command()
        .arg("unpack")
        .arg("--rootless")
        .arg("--image")
        .arg(image_ref)
        .arg(output))
    .await
    .context("Failed to unpack image into output directory")?;
    fs::write(output.join(".image_id"), image_id)
        .await
        .context("Failed to write bundle image ID")
}

// Run a command asynchronously with inherited output and reject unsuccessful exits.
async fn run(command: &mut Command) -> Result<()> {
    let description = format!("{command:?}");
    let status = command
        .stdin(Stdio::null())
        .status()
        .await
        .with_context(|| format!("Failed to start {description}"))?;
    if !status.success() {
        bail!("Command failed ({status}): {description}");
    }
    Ok(())
}
