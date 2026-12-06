use std::{collections::VecDeque, ffi::OsString, os::unix::fs::PermissionsExt, path::Path};

use anyhow::{Context, Result, bail};
use rig::{
    completion::ToolAnnotations,
    tool::{Tool, ToolContext, ToolExecutionError},
};
use rig_tools::{Shell, ShellArgs};
use serde_json::Value;
use tokio::fs;

/// Rig's shell execution with an explicitly selected Bash executable.
pub(super) struct Bash {
    shell: Shell,
    executable: String,
}

impl Bash {
    pub fn new(shell: Shell, executable: String) -> Self {
        Self { shell, executable }
    }

    // Check standard Bash locations without following container symlinks into the host.
    pub async fn find(rootfs: &Path) -> Result<Option<String>> {
        let root = fs::canonicalize(rootfs)
            .await
            .context("Failed to resolve rootfs for Bash detection")?;
        for candidate in ["bin/bash", "usr/bin/bash"] {
            let mut path = root.clone();
            let mut pending: VecDeque<OsString> = Path::new(candidate)
                .components()
                .map(|part| part.as_os_str().to_owned())
                .collect();
            let mut links = 0;
            let mut executable = false;
            while let Some(part) = pending.pop_front() {
                if part == "/" {
                    path.clone_from(&root);
                    continue;
                }
                if part == ".." {
                    if path != root {
                        path.pop();
                    }
                    continue;
                }
                if part == "." {
                    continue;
                }
                path.push(part);
                let metadata = match fs::symlink_metadata(&path).await {
                    Ok(metadata) => metadata,
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                        ) =>
                    {
                        break;
                    }
                    Err(error) => return Err(error).context("Failed to inspect Bash in rootfs"),
                };
                if metadata.is_symlink() {
                    links += 1;
                    if links > 40 {
                        bail!("Too many symlinks while checking /{candidate} in rootfs");
                    }
                    let target = fs::read_link(&path)
                        .await
                        .context("Failed to read Bash rootfs symlink")?;
                    path.pop();
                    for part in target.components().rev() {
                        pending.push_front(part.as_os_str().to_owned());
                    }
                } else if pending.is_empty() {
                    executable = metadata.is_file() && metadata.permissions().mode() & 0o111 != 0;
                }
            }
            if executable {
                return Ok(Some(format!("/{candidate}")));
            }
        }
        Ok(None)
    }
}

impl Tool for Bash {
    const NAME: &'static str = "bash";
    type Args = ShellArgs;
    type Output = String;
    type Error = ToolExecutionError;

    fn description(&self) -> String {
        self.shell.description().replacen("`sh -c`", "`bash -c`", 1)
    }

    fn parameters(&self) -> Value {
        self.shell.parameters()
    }

    fn annotations(&self) -> ToolAnnotations {
        self.shell.annotations().with_title("Bash")
    }

    async fn call(
        &self,
        context: &mut ToolContext,
        mut args: ShellArgs,
    ) -> Result<String, ToolExecutionError> {
        args.command = format!(
            "exec {} -c {}",
            quote(&self.executable),
            quote(&args.command)
        );
        self.shell.call(context, args).await
    }
}

// Quote one argument for Rig's outer POSIX shell.
fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}
