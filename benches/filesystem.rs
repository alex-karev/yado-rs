use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Stdio,
    time::Instant,
};

use anyhow::{Context, Result, ensure};
use oci_spec::runtime::{LinuxIdMappingBuilder, Spec};
use tokio::{fs, process::Command, task::JoinSet};
use yado_rs::{AgentBuilder, rootfs};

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

// Prepare one shared image, then run the filesystem workload in fresh agent overlays.
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() == Some(std::ffi::OsStr::new("--worker")) {
        let directory = PathBuf::from(args.next().context("Missing benchmark directory")?);
        return run(&directory, true).await;
    }

    let mut temp = tempfile::tempdir()?;
    println!("Preparing Python Alpine image and {FILES} lower-layer files (not timed)...");
    let base = temp.path().join("base");
    rootfs::build(
        rootfs::Source::Image("docker.io/library/python:3.13-alpine".into()),
        &base,
    )
    .await?;
    let lower = base.join("rootfs/io-bench/lower");
    fs::create_dir_all(&lower).await?;
    let payload = vec![b'x'; FILE_SIZE];
    for index in 0..FILES {
        fs::write(lower.join(index.to_string()), &payload).await?;
    }

    // Keep storage on failures rather than risk deleting through a surviving mount.
    temp.disable_cleanup(true);
    println!("Benchmark storage: {}", temp.path().display());
    {
        // Use the same rootless namespace setup for both backends; prepare images outside it.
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
            .context("Failed to start kernel-overlayfs namespace worker")?;
        ensure!(
            status.success(),
            "Kernel benchmark failed; storage retained at {}",
            temp.path().display()
        );
    }
    temp.disable_cleanup(false);
    Ok(())
}

// Configure the process and collect buffered filesystem timings from concurrent fresh overlays.
async fn run(directory: &Path, nested_userns: bool) -> Result<()> {
    let count = setting("YADO_BENCH_AGENTS", 5)?;
    let concurrency = setting("YADO_BENCH_CONCURRENCY", 10)?.min(count);
    let base = directory.join("base");
    let config_path = base.join("config.json");
    let mut config: Spec = serde_json::from_slice(&fs::read(&config_path).await?)?;
    let process = config
        .process_mut()
        .as_mut()
        .context("Missing OCI process")?;
    process.set_args(Some(vec!["/bin/sleep".into(), "infinity".into()]));
    process.set_terminal(Some(false));
    if nested_userns {
        // Namespace root maps to the invoking user's UID/GID outside the benchmark worker.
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
    }
    fs::write(&config_path, serde_json::to_vec_pretty(&config)?).await?;

    let backend = if cfg!(feature = "kernel-overlayfs") {
        "kernel OverlayFS"
    } else {
        "fuse-overlayfs"
    };
    println!(
        "Backend: {backend}; {count} agents, concurrency {concurrency}, {FILES} files x {FILE_SIZE} bytes per phase"
    );
    println!(
        "Buffered I/O, no fsync, warm shared lower layer; timings exclude spawn/exec/destroy overhead."
    );
    let mut samples: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    let mut tasks = JoinSet::new();
    let mut launched = 0;
    let mut completed = 0;
    let mut failure = None;
    let start = Instant::now();
    loop {
        while failure.is_none() && launched < count && tasks.len() < concurrency {
            tasks.spawn(run_agent(directory.to_owned()));
            launched += 1;
        }
        let Some(result) = tasks.join_next().await else {
            break;
        };
        match result
            .context("Filesystem benchmark task failed")
            .and_then(|result| result)
        {
            Ok(timings) => {
                completed += 1;
                for (phase, milliseconds) in timings {
                    samples.entry(phase).or_default().push(milliseconds);
                }
                if completed % 100 == 0 || completed == count {
                    println!("Completed {completed}/{count} agents");
                }
            }
            Err(error) => {
                eprintln!("Agent failed: {error:#}");
                if failure.is_none() {
                    failure = Some(error);
                }
            }
        }
    }
    if let Some(error) = failure {
        return Err(error);
    }
    let elapsed = start.elapsed().as_secs_f64();
    println!(
        "\n{count} agent lifecycles completed in {elapsed:.3} s ({:.2} agents/s)",
        count as f64 / elapsed
    );
    println!("{backend} results (milliseconds per {FILES} files):");
    for (phase, mut timings) in samples {
        timings.sort_by(f64::total_cmp);
        let mean = timings.iter().sum::<f64>() / timings.len() as f64;
        println!(
            "{phase:18} mean {mean:9.3}  median {:9.3}  min {:9.3}  max {:9.3}",
            timings[timings.len() / 2],
            timings[0],
            timings.last().unwrap()
        );
    }
    Ok(())
}

// Run one filesystem workload in a fresh agent and destroy it before reporting measurements.
async fn run_agent(directory: PathBuf) -> Result<BTreeMap<String, f64>> {
    let mut agent = AgentBuilder::new(
        directory.join("containers"),
        directory.join("runtime"),
        directory.join("base"),
    )
    .spawn()
    .await?;
    let result = agent.cmd(["/usr/local/bin/python3", "-c", WORKLOAD]).await;
    agent.destroy().await?;
    let output = result?;
    ensure!(
        output.status.success(),
        "Filesystem workload failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).context("Invalid filesystem timings")
}

// Read a positive agent-count or concurrency setting, using its default when unset.
fn setting(name: &str, default: usize) -> Result<usize> {
    let value = match std::env::var(name) {
        Ok(value) => value.parse().with_context(|| format!("Invalid {name}"))?,
        Err(std::env::VarError::NotPresent) => default,
        Err(error) => return Err(error).with_context(|| format!("Invalid {name}")),
    };
    ensure!(value > 0, "{name} must be positive");
    Ok(value)
}
