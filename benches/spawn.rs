use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{Result, ensure};
use yado_rs::{ContainerBuilder, ContainerSource, build_rootfs};

mod common;
use common::BenchRuntime;

struct Sample {
    spawn: Duration,
    exec: Duration,
    destroy: Duration,
    lifecycle: Duration,
}

// Prepare a shared rootfs once, then compare bounded container lifecycles across runtimes.
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let runtimes = common::runtimes()?;
    let count = common::setting("YADO_BENCH_CONTAINERS", 100)?;
    let concurrency = common::setting("YADO_BENCH_CONCURRENCY", 10)?.min(count);
    let mut temp = tempfile::tempdir()?;
    let base = temp.path().join("base");
    println!("Preparing shared Alpine rootfs (not timed)...");
    build_rootfs(
        ContainerSource::Image("docker.io/library/alpine:3.22".into()),
        &base,
    )
    .await?;

    // Keep failed storage rather than risk deleting through a surviving mount.
    temp.disable_cleanup(true);
    println!("Benchmark storage: {}", temp.path().display());
    let mut summaries = Vec::new();
    let mut failures = Vec::new();
    for (index, runtime) in runtimes.into_iter().enumerate() {
        let directory = temp.path().join(format!("runtime-{index}"));
        match run(runtime.clone(), &base, &directory, count, concurrency).await {
            Ok(summary) => summaries.push((runtime.label, summary)),
            Err(error) => {
                eprintln!("{} failed: {error:#}", runtime.label);
                failures.push(format!("{}: {error:#}", runtime.label));
            }
        }
    }
    println!("\nRuntime comparison ({count} containers each, concurrency {concurrency}):");
    println!(
        "{:<30} {:>10} {:>14} {:>15} {:>18}",
        "Runtime", "Total (s)", "Containers/s", "Spawn mean ms", "Lifecycle mean ms"
    );
    for (label, (elapsed, spawn, lifecycle)) in summaries {
        println!(
            "{label:<30} {elapsed:10.3} {:14.2} {spawn:15.3} {lifecycle:18.3}",
            count as f64 / elapsed
        );
    }
    ensure!(
        failures.is_empty(),
        "Benchmark failures; storage retained at {}:\n{}",
        temp.path().display(),
        failures.join("\n")
    );
    temp.disable_cleanup(false);
    Ok(())
}

// Include explicit destruction in every job so concurrency bounds running containers too.
async fn run(
    runtime: BenchRuntime,
    base: &Path,
    directory: &Path,
    count: usize,
    concurrency: usize,
) -> Result<(f64, f64, f64)> {
    println!(
        "\nRuntime: {}; {count} containers, concurrency {concurrency}",
        runtime.label
    );
    let start = Instant::now();
    let samples = common::run_jobs(count, concurrency, || {
        run_container(runtime.clone(), base.to_owned(), directory.to_owned())
    })
    .await?;
    let elapsed = start.elapsed().as_secs_f64();
    let spawn = report("Spawn", samples.iter().map(|sample| sample.spawn).collect());
    report("Exec", samples.iter().map(|sample| sample.exec).collect());
    report(
        "Destroy",
        samples.iter().map(|sample| sample.destroy).collect(),
    );
    let lifecycle = report(
        "Full lifecycle",
        samples.iter().map(|sample| sample.lifecycle).collect(),
    );
    Ok((elapsed, spawn, lifecycle))
}

// Measure spawn, command execution and explicit destruction separately.
async fn run_container(runtime: BenchRuntime, base: PathBuf, directory: PathBuf) -> Result<Sample> {
    let start = Instant::now();
    let mut container = runtime
        .configure(
            ContainerBuilder::new(ContainerSource::Rootfs(base))
                .keep_alive()
                .runtime_state(directory.join("state"))
                .storage_path(directory.join("storage")),
        )
        .spawn()
        .await?;
    let spawn = start.elapsed();
    let exec_start = Instant::now();
    let output = container.exec(["/bin/sh", "-c", "printf hello"]).await;
    let exec = exec_start.elapsed();
    let destroy_start = Instant::now();
    container.destroy().await?;
    let destroy = destroy_start.elapsed();
    let lifecycle = start.elapsed();
    let output = output?;
    ensure!(
        output.status.success(),
        "Command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    ensure!(output.stdout == b"hello", "Unexpected command output");
    Ok(Sample {
        spawn,
        exec,
        destroy,
        lifecycle,
    })
}

// Print latency statistics and return the mean in milliseconds.
fn report(label: &str, mut samples: Vec<Duration>) -> f64 {
    samples.sort_unstable();
    let mean =
        samples.iter().map(Duration::as_secs_f64).sum::<f64>() / samples.len() as f64 * 1000.0;
    let p95 = samples[(samples.len() * 95).div_ceil(100) - 1];
    println!(
        "{label}: mean {mean:.3} ms, min {:.3} ms, p95 {:.3} ms, max {:.3} ms",
        samples[0].as_secs_f64() * 1000.0,
        p95.as_secs_f64() * 1000.0,
        samples.last().unwrap().as_secs_f64() * 1000.0
    );
    mean
}
