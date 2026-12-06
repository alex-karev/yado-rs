use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Stdio,
    time::Instant,
};

use anyhow::{Context, Result, ensure};
use oci_spec::runtime::{LinuxIdMappingBuilder, Spec};
use tokio::{fs, process::Command};
use yado_rs::{ContainerBuilder, ContainerSource, build_rootfs};

mod common;
use common::BenchRuntime;

const FILES: usize = 2_000;
const FILE_SIZE: usize = 4_096;
const WORKLOAD: &str = r#"
import json, os, time
from pathlib import Path

lower = Path('/io-bench/lower')
upper = Path('/io-bench/created')
files = sorted(lower.iterdir())
results = {}
payload = b'x' * 4096

def measure(name, operation):
    start = time.perf_counter()
    operation()
    results[name] = (time.perf_counter() - start) * 1000

def read_lower():
    for path in files:
        with open(path, 'rb') as f:
            assert len(f.read()) == 4096

def stat_lower():
    for path in files:
        os.stat(path)

def copy_up():
    for path in files:
        with open(path, 'r+b') as f:
            f.write(b'y')

def create():
    upper.mkdir()
    for i in range(len(files)):
        with open(upper / str(i), 'wb') as f:
            f.write(payload)

def read_created():
    for i in range(len(files)):
        with open(upper / str(i), 'rb') as f:
            assert f.read() == payload

def delete_created():
    for i in range(len(files)):
        os.unlink(upper / str(i))
    upper.rmdir()

measure('read lower', read_lower)
measure('stat lower', stat_lower)
measure('copy-up write', copy_up)
measure('create + write', create)
measure('read created', read_created)
measure('delete created', delete_created)
print(json.dumps(results))
"#;

struct Summary {
    elapsed: f64,
    means: BTreeMap<String, f64>,
}

// Prepare one shared image outside the rootless namespace, then compare runtime overlays.
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() == Some(std::ffi::OsStr::new("--worker")) {
        let directory = PathBuf::from(args.next().context("Missing benchmark directory")?);
        return compare(&directory).await;
    }
    // Validate runtime selection before preparing images.
    common::runtimes()?;
    common::setting("YADO_BENCH_CONTAINERS", 100)?;
    common::setting("YADO_BENCH_CONCURRENCY", 10)?;
    let mut temp = tempfile::tempdir()?;
    println!("Preparing Python Alpine image and {FILES} lower-layer files (not timed)...");
    let base = temp.path().join("base");
    build_rootfs(
        ContainerSource::Image("docker.io/library/python:3.13-alpine".into()),
        &base,
    )
    .await?;
    let lower = base.join("rootfs/io-bench/lower");
    fs::create_dir_all(&lower).await?;
    let payload = vec![b'x'; FILE_SIZE];
    for index in 0..FILES {
        fs::write(lower.join(index.to_string()), &payload).await?;
    }

    // Every runtime uses the same rootless namespace and prepared lower layer.
    temp.disable_cleanup(true);
    println!("Benchmark storage: {}", temp.path().display());
    let status = Command::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--propagation",
            "private",
        ])
        .arg(std::env::current_exe()?)
        .arg("--worker")
        .arg(temp.path())
        .stdin(Stdio::null())
        .status()
        .await
        .context("Failed to start OverlayFS namespace worker")?;
    ensure!(
        status.success(),
        "Filesystem benchmark failed; storage retained at {}",
        temp.path().display()
    );
    temp.disable_cleanup(false);
    Ok(())
}

// Configure namespace mappings once and run each runtime with isolated state and storage.
async fn compare(directory: &Path) -> Result<()> {
    let runtimes = common::runtimes()?;
    let count = common::setting("YADO_BENCH_CONTAINERS", 100)?;
    let concurrency = common::setting("YADO_BENCH_CONCURRENCY", 10)?.min(count);
    let base = directory.join("base");
    let config_path = base.join("config.json");
    let mut config: Spec = serde_json::from_slice(&fs::read(&config_path).await?)?;
    let linux = config
        .linux_mut()
        .as_mut()
        .context("Missing OCI Linux config")?;
    let mapping = LinuxIdMappingBuilder::default()
        .container_id(0_u32)
        .host_id(0_u32)
        .size(1_u32)
        .build()?;
    linux.set_uid_mappings(Some(vec![mapping.clone()]));
    linux.set_gid_mappings(Some(vec![mapping]));
    fs::write(&config_path, serde_json::to_vec_pretty(&config)?).await?;

    println!(
        "Buffered I/O, no fsync, shared lower layer; phase timings exclude spawn/exec/destroy overhead."
    );
    println!(
        "Runtime order is sequential; shared-cache warmth and host load can affect comparisons."
    );
    let mut summaries = Vec::new();
    let mut failures = Vec::new();
    for (index, runtime) in runtimes.into_iter().enumerate() {
        let storage = directory.join(format!("runtime-{index}"));
        match run(runtime.clone(), &base, &storage, count, concurrency).await {
            Ok(summary) => summaries.push((runtime.label, summary)),
            Err(error) => {
                eprintln!("{} failed: {error:#}", runtime.label);
                failures.push(format!("{}: {error:#}", runtime.label));
            }
        }
    }
    println!("\nRuntime comparison ({count} containers each, concurrency {concurrency}):");
    for (label, summary) in summaries {
        println!(
            "{label}: {:.3} s total, {:.2} containers/s",
            summary.elapsed,
            count as f64 / summary.elapsed
        );
        for (phase, mean) in summary.means {
            println!("  {phase:18} mean {mean:9.3} ms per {FILES} files");
        }
    }
    ensure!(
        failures.is_empty(),
        "Runtime benchmark failures:\n{}",
        failures.join("\n")
    );
    Ok(())
}

// Collect per-container timings while bounding full lifecycles, including destruction.
async fn run(
    runtime: BenchRuntime,
    base: &Path,
    directory: &Path,
    count: usize,
    concurrency: usize,
) -> Result<Summary> {
    println!(
        "\nRuntime: {}; {count} containers, concurrency {concurrency}, {FILES} files x {FILE_SIZE} bytes per phase",
        runtime.label
    );
    let start = Instant::now();
    let results = common::run_jobs(count, concurrency, || {
        run_container(runtime.clone(), base.to_owned(), directory.to_owned())
    })
    .await?;
    let elapsed = start.elapsed().as_secs_f64();
    let mut samples: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    for result in results {
        for (phase, milliseconds) in result {
            samples.entry(phase).or_default().push(milliseconds);
        }
    }
    let mut means = BTreeMap::new();
    for (phase, mut timings) in samples {
        timings.sort_by(f64::total_cmp);
        let mean = timings.iter().sum::<f64>() / timings.len() as f64;
        println!(
            "{phase:18} mean {mean:9.3}  median {:9.3}  min {:9.3}  max {:9.3}",
            timings[timings.len() / 2],
            timings[0],
            timings.last().unwrap()
        );
        means.insert(phase, mean);
    }
    Ok(Summary { elapsed, means })
}

// Execute the workload in a fresh container and explicitly destroy it before returning.
async fn run_container(
    runtime: BenchRuntime,
    base: PathBuf,
    directory: PathBuf,
) -> Result<BTreeMap<String, f64>> {
    let mut container = runtime
        .configure(
            ContainerBuilder::new(ContainerSource::Rootfs(base))
                .keep_alive()
                .runtime_state(directory.join("state"))
                .storage_path(directory.join("storage")),
        )
        .spawn()
        .await?;
    let result = container
        .exec(["/usr/local/bin/python3", "-c", WORKLOAD])
        .await;
    container.destroy().await?;
    let output = result?;
    ensure!(
        output.status.success(),
        "Filesystem workload failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let timings: BTreeMap<String, f64> =
        serde_json::from_slice(&output.stdout).context("Invalid filesystem timings")?;
    ensure!(
        timings.len() == 6
            && timings
                .values()
                .all(|value| value.is_finite() && *value >= 0.0),
        "Invalid filesystem measurements"
    );
    Ok(timings)
}
