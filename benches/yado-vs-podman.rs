use std::{
    path::{Path, PathBuf},
    process::Stdio,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use yado_rs::{ContainerBuilder, rootfs, runtime::Crun};

#[allow(dead_code)]
mod common;

struct Sample {
    spawn: Duration,
    create: Duration,
    start: Duration,
    exec: Duration,
    destroy: Duration,
    lifecycle: Duration,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let count = common::setting("YADO_BENCH_CONTAINERS", 100)?;
    let concurrency = common::setting("YADO_BENCH_CONCURRENCY", 10)?.min(count);
    let mut temp = tempfile::tempdir()?;
    let base = temp.path().join("base");
    println!("Preparing shared Alpine rootfs (not timed)...");
    rootfs::build(
        rootfs::Source::Image("docker.io/library/alpine:3.22".into()),
        &base,
    )
    .await?;

    temp.disable_cleanup(true);
    println!("Benchmark storage: {}", temp.path().display());
    let yado_runtime = resolve_executable("crun")?;
    println!("Yado Crun: {}", yado_runtime.display());

    let podman_directory = temp.path().join("podman");
    let (mut service, socket) = start_podman_service(&podman_directory).await?;
    prepare_podman(&socket).await?;

    let podman_result = run_podman(&socket, count, concurrency).await;
    let _ = service.start_kill();
    let _ = service.wait().await;
    let podman = podman_result?;

    let yado = run_yado(&base, &temp.path().join("yado"), count, concurrency).await?;

    println!("\nComparison ({count} containers each, concurrency {concurrency}):");
    println!(
        "{:<24} {:>10} {:>14} {:>15} {:>18}",
        "Backend", "Total (s)", "Containers/s", "Spawn mean ms", "Lifecycle mean ms"
    );
    for (label, (elapsed, spawn, lifecycle)) in [("Podman + Crun", podman), ("Yado + Crun", yado)] {
        println!(
            "{label:<24} {elapsed:10.3} {:14.2} {spawn:15.3} {lifecycle:18.3}",
            count as f64 / elapsed
        );
    }

    temp.disable_cleanup(false);
    Ok(())
}

async fn start_podman_service(directory: &Path) -> Result<(tokio::process::Child, PathBuf)> {
    tokio::fs::create_dir_all(directory.join("root")).await?;
    tokio::fs::create_dir_all(directory.join("runroot")).await?;
    tokio::fs::create_dir_all(directory.join("tmp")).await?;
    let socket = directory.join("podman.sock");
    let mut command = tokio::process::Command::new("podman");
    command
        .arg("--root")
        .arg(directory.join("root"))
        .arg("--runroot")
        .arg(directory.join("runroot"))
        .arg("--tmpdir")
        .arg(directory.join("tmp"))
        .args(["system", "service", "--time", "0"])
        .arg(format!("unix://{}", socket.display()))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let child = command.spawn().context("Start isolated Podman service")?;

    for _ in 0..200 {
        if tokio::fs::try_exists(&socket).await.unwrap_or(false) {
            let output = podman_remote(&socket)
                .args(["info", "--format", "{{.Host.OCIRuntime.Path}}"])
                .output()
                .await?;
            if output.status.success() {
                println!(
                    "Podman Crun: {}",
                    String::from_utf8_lossy(&output.stdout).trim()
                );
                return Ok((child, socket));
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(anyhow::anyhow!(
        "Podman service socket did not become ready"
    ))
}

fn podman_remote(socket: &Path) -> tokio::process::Command {
    let mut command = tokio::process::Command::new("podman");
    command
        .args(["--remote", "--url"])
        .arg(format!("unix://{}", socket.display()));
    command
}

async fn prepare_podman(socket: &Path) -> Result<()> {
    podman_remote(socket)
        .args(["pull", "docker.io/library/alpine:3.22"])
        .stdout(Stdio::null())
        .output()
        .await?
        .success("Podman image pull")
}

async fn run_podman(socket: &Path, count: usize, concurrency: usize) -> Result<(f64, f64, f64)> {
    println!("\nPodman + Crun: {count} containers, concurrency {concurrency}");
    let start = Instant::now();
    let samples = common::run_jobs(count, concurrency, || {
        run_podman_container(socket.to_owned())
    })
    .await?;
    let elapsed = start.elapsed().as_secs_f64();
    let spawn = report("Podman spawn", samples.iter().map(|s| s.spawn).collect());
    report("Podman create", samples.iter().map(|s| s.create).collect());
    report("Podman start", samples.iter().map(|s| s.start).collect());
    report("Podman exec", samples.iter().map(|s| s.exec).collect());
    report(
        "Podman destroy",
        samples.iter().map(|s| s.destroy).collect(),
    );
    let lifecycle = report(
        "Podman lifecycle",
        samples.iter().map(|s| s.lifecycle).collect(),
    );
    Ok((elapsed, spawn, lifecycle))
}

async fn run_podman_container(socket: PathBuf) -> Result<Sample> {
    static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
    let name = format!(
        "yado-bench-{}-{}",
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    );
    let lifecycle_start = Instant::now();
    let create_start = Instant::now();
    podman_remote(&socket)
        .arg("create")
        .arg("--name")
        .arg(&name)
        .args(["--network", "none"])
        .arg("docker.io/library/alpine:3.22")
        .args(["/bin/sleep", "infinity"])
        .output()
        .await?
        .success("Podman create")?;
    let create = create_start.elapsed();

    let start_start = Instant::now();
    podman_remote(&socket)
        .args(["start", &name])
        .output()
        .await?
        .success("Podman start")?;
    let start = start_start.elapsed();
    let spawn = lifecycle_start.elapsed();

    let exec_start = Instant::now();
    let output = podman_remote(&socket)
        .args(["exec", &name, "/bin/sh", "-c", "printf hello"])
        .output()
        .await?;
    let exec = exec_start.elapsed();
    let destroy_start = Instant::now();
    podman_remote(&socket)
        .args(["rm", "--force", "--time", "0", &name])
        .output()
        .await?
        .success("Podman remove")?;
    let destroy = destroy_start.elapsed();
    let lifecycle = lifecycle_start.elapsed();
    ensure!(
        output.status.success(),
        "Podman exec failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    ensure!(output.stdout == b"hello", "Unexpected Podman exec output");
    Ok(Sample {
        spawn,
        create,
        start,
        exec,
        destroy,
        lifecycle,
    })
}

async fn run_yado(
    base: &Path,
    directory: &Path,
    count: usize,
    concurrency: usize,
) -> Result<(f64, f64, f64)> {
    println!("\nYado + Crun: {count} containers, concurrency {concurrency}");
    let start = Instant::now();
    let samples = common::run_jobs(count, concurrency, || {
        run_yado_container(base.to_owned(), directory.to_owned())
    })
    .await?;
    let elapsed = start.elapsed().as_secs_f64();
    let spawn = report("Yado spawn", samples.iter().map(|s| s.spawn).collect());
    report("Yado exec", samples.iter().map(|s| s.exec).collect());
    report("Yado destroy", samples.iter().map(|s| s.destroy).collect());
    let lifecycle = report(
        "Yado lifecycle",
        samples.iter().map(|s| s.lifecycle).collect(),
    );
    Ok((elapsed, spawn, lifecycle))
}

async fn run_yado_container(base: PathBuf, directory: PathBuf) -> Result<Sample> {
    let lifecycle_start = Instant::now();
    let mut container = ContainerBuilder::new(base)
        .runtime(Crun::new("crun"))
        .keep_alive()
        .disable_network()
        .runtime_state(directory.join("state"))
        .storage_path(directory.join("storage"))
        .spawn()
        .await?;
    let spawn = lifecycle_start.elapsed();
    let exec_start = Instant::now();
    let output = container.exec(["/bin/sh", "-c", "printf hello"]).await;
    let exec = exec_start.elapsed();
    let destroy_start = Instant::now();
    container.destroy().await?;
    let destroy = destroy_start.elapsed();
    let lifecycle = lifecycle_start.elapsed();
    let output = output?;
    ensure!(
        output.status.success(),
        "Yado exec failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    ensure!(output.stdout == b"hello", "Unexpected Yado exec output");
    Ok(Sample {
        spawn,
        create: Duration::ZERO,
        start: Duration::ZERO,
        exec,
        destroy,
        lifecycle,
    })
}

fn resolve_executable(name: &str) -> Result<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    for directory in std::env::split_paths(&path) {
        let candidate = directory.join(name);
        if candidate.is_file() {
            return candidate.canonicalize().map_err(Into::into);
        }
    }
    anyhow::bail!("Could not find {name:?} on PATH")
}

trait CommandOutputExt {
    fn success(self, operation: &str) -> Result<()>;
}

impl CommandOutputExt for std::process::Output {
    fn success(self, operation: &str) -> Result<()> {
        ensure!(
            self.status.success(),
            "{operation} failed: {}",
            String::from_utf8_lossy(&self.stderr)
        );
        Ok(())
    }
}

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
