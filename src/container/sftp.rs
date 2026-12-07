use std::{ffi::OsStr, process::Stdio, sync::Arc};

use anyhow::{Context, Result, bail};
use openssh_sftp_client::{Sftp, SftpOptions, fs::Fs};
use tokio::{
    io::AsyncReadExt,
    process::{Child, ChildStderr, Command},
    task::JoinHandle,
};

use super::Container;

/// An SFTP session running inside a container.
///
/// The session keeps the container alive. Dropping it terminates the runtime
/// transport; use [`Self::close`] to wait for a graceful shutdown. Filesystem
/// handles obtained through [`Self::fs`] become unusable after it is closed.
pub struct ContainerSftp {
    sftp: Sftp,
    child: Child,
    stderr: JoinHandle<Vec<u8>>,
    _container: Arc<Container>,
}

impl Container {
    /// Start an SFTP session using a server executable inside the container.
    ///
    /// The executable and its dependencies must already be installed inside
    /// the container. This uses the current exec user, cwd and environment;
    /// later changes do not affect the session. No SSH daemon or keys are used.
    pub async fn sftp(self: &Arc<Self>, server: impl AsRef<OsStr>) -> Result<ContainerSftp> {
        use std::os::unix::ffi::OsStrExt;
        let server = server.as_ref();
        if server.is_empty() || server.as_bytes().contains(&0) {
            bail!("Invalid SFTP server executable");
        }
        let transport = self.transport()?;
        let (program, args) = transport
            .split_first()
            .context("Runtime returned an empty transport")?;
        // Pass the server as a positional parameter rather than interpolating it
        // into shell text. The runtime transport ends with `sh -c`.
        let mut child = Command::new(program)
            .args(args)
            .arg("exec \"$1\"")
            .arg("yado-sftp")
            .arg(server)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .context("Failed to start SFTP transport")?;
        let stdin = child.stdin.take().context("SFTP transport has no stdin")?;
        let stdout = child
            .stdout
            .take()
            .context("SFTP transport has no stdout")?;
        let stderr = child
            .stderr
            .take()
            .context("SFTP transport has no stderr")?;
        let stderr = tokio::spawn(collect_stderr(stderr));
        let sftp = match Sftp::new(stdin, stdout, SftpOptions::default()).await {
            Ok(sftp) => sftp,
            Err(error) => {
                let _ = child.kill().await;
                let diagnostics = stderr.await.unwrap_or_default();
                let detail = String::from_utf8_lossy(&diagnostics);
                bail!("Failed to initialize SFTP: {error}: {}", detail.trim());
            }
        };
        Ok(ContainerSftp {
            sftp,
            child,
            stderr,
            _container: Arc::clone(self),
        })
    }
}

impl ContainerSftp {
    /// Create an async filesystem handle for this session.
    ///
    /// Drop all `Fs` and file handles before calling [`Self::close`], which
    /// waits for outstanding handles and requests to finish.
    pub fn fs(&self) -> Fs {
        self.sftp.fs()
    }

    /// Close the protocol connection and wait for the runtime process.
    ///
    /// Drop all filesystem and file handles first. If this future is cancelled,
    /// the runtime transport is killed on drop instead.
    pub async fn close(mut self) -> Result<()> {
        let result = self.sftp.close().await;
        let status = self
            .child
            .wait()
            .await
            .context("Failed to wait for SFTP transport")?;
        let diagnostics = self.stderr.await.context("SFTP stderr task failed")?;
        result.context("Failed to close SFTP session")?;
        if !status.success() {
            bail!(
                "SFTP transport failed ({status}): {}",
                String::from_utf8_lossy(&diagnostics).trim()
            );
        }
        Ok(())
    }
}

// Always drain stderr to avoid blocking the transport, retaining a bounded prefix.
async fn collect_stderr(mut stderr: ChildStderr) -> Vec<u8> {
    const MAX: usize = 16 * 1024;
    let mut captured = Vec::new();
    let mut buf = [0; 4096];
    loop {
        match stderr.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => captured.extend_from_slice(&buf[..n.min(MAX.saturating_sub(captured.len()))]),
        }
    }
    captured
}
