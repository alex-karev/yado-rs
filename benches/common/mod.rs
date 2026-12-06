use std::future::Future;

use anyhow::{Context, Result, ensure};
use tokio::task::JoinSet;
use yado_rs::{
    ContainerBuilder, cleanup,
    runtime::{Crun, Runc, Youki},
};

/// A supported backend and its executable; one entry in YADO_BENCH_RUNTIMES.
#[derive(Clone)]
pub struct BenchRuntime {
    pub label: String,
    executable: String,
    backend: String,
}

impl BenchRuntime {
    pub fn configure(&self, builder: ContainerBuilder) -> ContainerBuilder {
        match self.backend.as_str() {
            "crun" => builder.runtime(Crun::new(self.executable.clone())),
            "runc" => builder.runtime(Runc::new(self.executable.clone())),
            "youki" => builder.runtime(Youki::new(self.executable.clone())),
            _ => unreachable!("runtime selection is validated"),
        }
    }
}

// Default to every supported backend. Use backend=/path/to/binary to compare versions.
pub fn runtimes() -> Result<Vec<BenchRuntime>> {
    let value = match std::env::var("YADO_BENCH_RUNTIMES") {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => "crun,runc,youki".into(),
        Err(error) => return Err(error).context("Invalid YADO_BENCH_RUNTIMES"),
    };
    value
        .split(',')
        .map(|entry| {
            let entry = entry.trim();
            ensure!(
                !entry.is_empty(),
                "YADO_BENCH_RUNTIMES contains an empty entry"
            );
            let (backend, executable) = entry.split_once('=').unwrap_or((entry, entry));
            ensure!(
                matches!(backend.trim(), "crun" | "runc" | "youki"),
                "Unsupported runtime {backend:?}; available backends: crun, runc, youki"
            );
            let executable = executable.trim();
            ensure!(
                !executable.is_empty(),
                "Missing executable in runtime entry {entry:?}"
            );
            Ok(BenchRuntime {
                label: entry.into(),
                executable: executable.into(),
                backend: backend.trim().into(),
            })
        })
        .collect()
}

// Read a positive benchmark setting or use its default when unset.
pub fn setting(name: &str, default: usize) -> Result<usize> {
    let value = match std::env::var(name) {
        Ok(value) => value.parse().with_context(|| format!("Invalid {name}"))?,
        Err(std::env::VarError::NotPresent) => default,
        Err(error) => return Err(error).with_context(|| format!("Invalid {name}")),
    };
    ensure!(value > 0, "{name} must be positive");
    Ok(value)
}

// Bound complete container lifecycles, drain in-flight jobs on failure, then await Drop fallbacks.
pub async fn run_jobs<T, F, Fut>(count: usize, concurrency: usize, mut job: F) -> Result<Vec<T>>
where
    T: Send + 'static,
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T>> + Send + 'static,
{
    let mut tasks = JoinSet::new();
    let mut launched = 0;
    let mut samples = Vec::with_capacity(count);
    let mut failure = None;
    loop {
        while failure.is_none() && launched < count && tasks.len() < concurrency {
            tasks.spawn(job());
            launched += 1;
        }
        let Some(result) = tasks.join_next().await else {
            break;
        };
        match result
            .context("Benchmark task failed")
            .and_then(|result| result)
        {
            Ok(sample) => samples.push(sample),
            Err(error) => {
                eprintln!("Container failed: {error:#}");
                if failure.is_none() {
                    failure = Some(error);
                }
            }
        }
    }
    let cleanup_result = cleanup().await;
    if let Some(error) = failure {
        if let Err(cleanup_error) = cleanup_result {
            eprintln!("Background cleanup failed: {cleanup_error:#}");
        }
        return Err(error);
    }
    cleanup_result?;
    Ok(samples)
}
