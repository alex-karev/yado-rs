//! Discover host device nodes for the privileged OCI configuration.

use std::{
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use oci_spec::runtime::{LinuxDevice, LinuxDeviceBuilder, LinuxDeviceType};
use tokio::fs;

/// Enumerate device nodes without following symlinks or traversing devpts/shm.
/// Host ownership and permissions are recorded; the runtime and user namespace
/// still determine whether each node can be exposed and accessed.
pub(crate) async fn host_devices() -> Result<Vec<LinuxDevice>> {
    let mut pending = vec![PathBuf::from("/dev")];
    let mut devices = Vec::new();
    while let Some(directory) = pending.pop() {
        let mut entries = fs::read_dir(&directory).await.with_context(|| {
            format!(
                "Failed to inspect host device directory {}",
                directory.display()
            )
        })?;
        while let Some(entry) = entries.next_entry().await.with_context(|| {
            format!(
                "Failed to read host device directory {}",
                directory.display()
            )
        })? {
            let path = entry.path();
            if path == Path::new("/dev/pts") || path == Path::new("/dev/shm") {
                continue;
            }
            let metadata = fs::symlink_metadata(&path)
                .await
                .with_context(|| format!("Failed to inspect host device {}", path.display()))?;
            let kind = metadata.file_type();
            if kind.is_dir() {
                pending.push(path);
            } else if kind.is_char_device() || kind.is_block_device() {
                let device_type = if kind.is_char_device() {
                    LinuxDeviceType::C
                } else {
                    LinuxDeviceType::B
                };
                let rdev = metadata.rdev();
                let device = LinuxDeviceBuilder::default()
                    .path(path.clone())
                    .typ(device_type)
                    .major(i64::from(libc::major(rdev)))
                    .minor(i64::from(libc::minor(rdev)))
                    .file_mode(metadata.mode() & 0o7777)
                    .uid(metadata.uid())
                    .gid(metadata.gid())
                    .build()
                    .with_context(|| {
                        format!("Failed to configure host device {}", path.display())
                    })?;
                devices.push(device);
            }
        }
    }
    devices.sort_by(|a, b| a.path().cmp(b.path()));
    Ok(devices)
}
