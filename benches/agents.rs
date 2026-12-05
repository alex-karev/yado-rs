use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use oci_spec::runtime::Spec;
use tokio::{fs, task::JoinSet};
use yado_rs::{AgentBuilder, cleanup, rootfs};

// Prepare a shared rootfs and measure bounded concurrent agent lifecycles.
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let count = setting("YADO_BENCH_AGENTS", 100)?;
    let concurrency = setting("YADO_BENCH_CONCURRENCY", 10)?.min(count);
    let mut temp = tempfile::tempdir()?;
    let base = temp.path().join("base");
    let storage = temp.path().join("containers");
    let runtime_state = temp.path().join("runtime");

    println!("Preparing shared Alpine rootfs (not timed)...");
    rootfs::build(
        rootfs::Source::Image("docker.io/library/alpine:3.22".into()),
        &base,
    )
    .await?;
    let config_path = base.join("config.json");
    let mut config: Spec = serde_json::from_slice(&fs::read(&config_path).await?)?;
    let process = config
        .process_mut()
        .as_mut()
        .context("Missing OCI process")?;
    process.set_args(Some(vec!["/bin/sleep".into(), "infinity".into()]));
    process.set_terminal(Some(false));
    fs::write(config_path, serde_json::to_vec_pretty(&config)?).await?;

    // Preserve storage on failure instead of deleting files through a live mount.
    temp.disable_cleanup(true);
    println!("Benchmark storage: {}", temp.path().display());
    println!("Running {count} agents, concurrency {concurrency}...");
    let mut tasks = JoinSet::new();
    let mut launched = 0;
    let mut samples = Vec::with_capacity(count);
    let mut failure = None;
    let start = Instant::now();
    loop {
        while failure.is_none() && launched < count && tasks.len() < concurrency {
            tasks.spawn(run_agent(
                storage.clone(),
                runtime_state.clone(),
                base.clone(),
            ));
            launched += 1;
        }
        let Some(result) = tasks.join_next().await else {
            break;
        };
        match result
            .context("Agent benchmark task failed")
            .and_then(|result| result)
        {
            Ok(sample) => samples.push(sample),
            Err(error) => {
                eprintln!("Agent failed: {error:#}");
                if failure.is_none() {
                    failure = Some(error);
                }
            }
        }
    }
    let cleanup_result = cleanup().await;
    let elapsed = start.elapsed();
    if let Some(error) = failure {
        eprintln!(
            "Storage retained at {} for inspection",
            temp.path().display()
        );
        return Err(error);
    }

    cleanup_result?;

    let mut spawns: Vec<_> = samples.iter().map(|sample| sample.0).collect();
    let mut lifecycles: Vec<_> = samples.iter().map(|sample| sample.1).collect();
    println!(
        "\n{count} agents completed in {:.3} s ({:.2} agents/s)",
        elapsed.as_secs_f64(),
        count as f64 / elapsed.as_secs_f64()
    );
    report("Spawn", &mut spawns);
    report(
        "Full lifecycle (spawn + command + drop + cleanup)",
        &mut lifecycles,
    );
    temp.disable_cleanup(false);
    Ok(())
}

// Spawn one agent, execute a command and await Drop-triggered cleanup before returning timings.
async fn run_agent(
    storage: PathBuf,
    runtime_state: PathBuf,
    base: PathBuf,
) -> Result<(Duration, Duration)> {
    let start = Instant::now();
    let agent = AgentBuilder::new(storage, runtime_state, base)
        .spawn()
        .await?;
    let spawn_time = start.elapsed();
    let output = agent.cmd(["/bin/sh", "-c", "printf hello"]).await;
    drop(agent);
    cleanup().await?;
    let lifecycle_time = start.elapsed();
    let output = output?;
    ensure!(
        output.status.success(),
        "Command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    ensure!(output.stdout == b"hello", "Unexpected command output");
    Ok((spawn_time, lifecycle_time))
}

// Read a positive benchmark setting or use its default when unset.
fn setting(name: &str, default: usize) -> Result<usize> {
    let value = match std::env::var(name) {
        Ok(value) => value.parse().with_context(|| format!("Invalid {name}"))?,
        Err(std::env::VarError::NotPresent) => default,
        Err(error) => return Err(error).with_context(|| format!("Invalid {name}")),
    };
    ensure!(value > 0, "{name} must be positive");
    Ok(value)
}

// Print mean, minimum, nearest-rank p95 and maximum latency in milliseconds.
fn report(label: &str, samples: &mut [Duration]) {
    samples.sort_unstable();
    let mean = samples.iter().map(Duration::as_secs_f64).sum::<f64>() / samples.len() as f64;
    let p95 = samples[(samples.len() * 95).div_ceil(100) - 1];
    println!(
        "{label}: mean {:.3} ms, min {:.3} ms, p95 {:.3} ms, max {:.3} ms",
        mean * 1_000.0,
        samples[0].as_secs_f64() * 1_000.0,
        p95.as_secs_f64() * 1_000.0,
        samples.last().unwrap().as_secs_f64() * 1_000.0
    );
}
