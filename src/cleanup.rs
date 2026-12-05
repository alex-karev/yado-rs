use std::{
    future::Future,
    sync::{Mutex, OnceLock},
};

use anyhow::{Result, bail};
use tokio::runtime::Handle;
use tokio_util::task::TaskTracker;

/// Shared tracking and error reporting for this library's background cleanup tasks.
#[derive(Default)]
struct CleanupState {
    tasks: TaskTracker,
    errors: Mutex<Vec<String>>,
}

// Return the library-owned cleanup state.
fn state() -> &'static CleanupState {
    static STATE: OnceLock<CleanupState> = OnceLock::new();
    STATE.get_or_init(CleanupState::default)
}

// Log and retain a cleanup failure for the shutdown barrier.
fn record_error(message: String) {
    log::warn!("{message}");
    state()
        .errors
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .push(message);
}

// Register and schedule cleanup immediately without blocking the dropping thread.
pub(crate) fn schedule(id: String, future: impl Future<Output = Result<()>> + Send + 'static) {
    let Ok(handle) = Handle::try_current() else {
        record_error(format!(
            "Cannot clean up container {id}: no active Tokio runtime"
        ));
        return;
    };

    state().tasks.spawn_on(
        async move {
            if let Err(error) = future.await {
                record_error(format!("Failed to clean up container {id}: {error:#}"));
            }
        },
        &handle,
    );
}

/// Wait for scheduled container cleanup and report failures; drop all agents before calling.
///
/// Stop tasks that can create or own agents before awaiting this barrier. Keep the
/// Tokio runtimes running until it completes. This does not wait for live agents
/// or trigger their destruction, and does not report task panics or cancellation.
pub async fn cleanup() -> Result<()> {
    let state = state();
    state.tasks.close();
    state.tasks.wait().await;

    let errors = std::mem::take(
        &mut *state
            .errors
            .lock()
            .unwrap_or_else(|error| error.into_inner()),
    );
    if !errors.is_empty() {
        bail!("Container cleanup failed:\n{}", errors.join("\n"));
    }
    Ok(())
}
