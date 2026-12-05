use std::{path::Path, process::Stdio};

use anyhow::{Context, Result, bail};
use tokio::{fs, process::Command};

use super::container::Container;

// Derive overlay paths from the container and mount its writable rootfs.
pub(super) async fn mount_rootfs(container: &Container) -> Result<()> {
    let id = container.id.as_ref().context("Container has no ID")?;
    let directory = std::path::absolute(&container.storage_path)?.join(id);
    let source = fs::canonicalize(container.base_rootfs.join("rootfs"))
        .await
        .context("Failed to resolve overlay source")?;
    let target = fs::canonicalize(directory.join("merge"))
        .await
        .context("Failed to resolve overlay target")?;
    let upper = fs::canonicalize(directory.join("upper"))
        .await
        .context("Failed to resolve overlay upper directory")?;
    let work = fs::canonicalize(directory.join("work"))
        .await
        .context("Failed to resolve overlay work directory")?;

    // Reject option separators rather than interpreting them as extra mount options.
    for path in [&source, &upper, &work] {
        let path = path.to_str().context("Overlay path is not UTF-8")?;
        if path.contains([',', ':', '\\', '\n']) {
            bail!("Overlay path contains unsupported mount-option characters: {path}");
        }
    }
    let options = format!(
        "lowerdir={},upperdir={},workdir={}",
        source.display(),
        upper.display(),
        work.display()
    );

    #[cfg(not(feature = "kernel-overlayfs"))]
    let mut command = {
        // Default daemon mode returns after the filesystem has been mounted.
        let mut command = Command::new("fuse-overlayfs");
        command.arg("-o").arg(&options).arg(&target);
        command
    };
    #[cfg(feature = "kernel-overlayfs")]
    let mut command = {
        // Requires mount privileges in the caller's user/mount namespace.
        let mut command = Command::new("mount");
        command
            .args(["-t", "overlay", "-o"])
            .arg(&options)
            .arg("overlay")
            .arg(&target);
        command
    };

    let description = format!("{command:?}");
    let status = command
        .stdin(Stdio::null())
        .status()
        .await
        .with_context(|| format!("Failed to start {description}"))?;
    if !status.success() {
        bail!("Overlay mount failed ({status}): {description}");
    }
    Ok(())
}

// Unmount an overlay target using the selected backend's cleanup command.
pub(super) async fn unmount_rootfs(target: &Path) -> Result<()> {
    #[cfg(not(feature = "kernel-overlayfs"))]
    let mut command = {
        let mut command = Command::new("fusermount3");
        command.arg("-u");
        command
    };
    #[cfg(feature = "kernel-overlayfs")]
    let mut command = Command::new("umount");

    let status = command
        .arg("--")
        .arg(target)
        .stdin(Stdio::null())
        .status()
        .await
        .context("Failed to start rootfs unmount command")?;
    if !status.success() {
        bail!("Rootfs unmount failed ({status}): {}", target.display());
    }
    Ok(())
}
