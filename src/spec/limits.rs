//! Resource and process limit parsing, plus default OCI resource settings.
use std::{path::Path, sync::LazyLock};

use anyhow::{Context, Result};
use oci_spec::runtime::{LinuxResources, PosixRlimit};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

/// Container-wide OCI cgroup resource settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ContainerResources(pub LinuxResources);

impl ContainerResources {
    /// Parse a serializable value or a string containing OCI resources JSON.
    ///
    /// Uses the `oci-spec` crate's [`oci_spec::runtime::LinuxResources`] schema.
    /// Accepts that type directly, a `serde_json::Value`, or any other
    /// [`Serialize`] value with the same shape. Strings are parsed as JSON first.
    /// Nested resource types include [`oci_spec::runtime::LinuxMemory`],
    /// [`oci_spec::runtime::LinuxCpu`] and [`oci_spec::runtime::LinuxPids`].
    pub fn from(value: impl Serialize) -> Result<Self> {
        parse_oci(value)
            .map(Self)
            .context("Invalid container resources")
    }

    /// Load OCI resources JSON from a file using Tokio async I/O.
    pub async fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let json = tokio::fs::read_to_string(path)
            .await
            .with_context(|| format!("Failed to read container resources {}", path.display()))?;
        Self::from(json)
            .with_context(|| format!("Failed to parse container resources {}", path.display()))
    }

    /// Consume the wrapper and return the OCI resource settings.
    pub fn into_inner(self) -> LinuxResources {
        self.0
    }
}

/// POSIX process limits, represented in JSON as an array of OCI rlimit objects.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ContainerRlimits(pub Vec<PosixRlimit>);

impl ContainerRlimits {
    /// Parse a serializable value or a string containing an OCI rlimits JSON array.
    ///
    /// Uses an array of the `oci-spec` crate's [`oci_spec::runtime::PosixRlimit`]
    /// objects, each with `type`, `soft` and `hard` fields. Accepts a
    /// `Vec<PosixRlimit>` directly, a `serde_json::Value`, or any other
    /// [`Serialize`] value with the same shape. Strings are parsed as JSON first.
    /// Limit kinds are defined by [`oci_spec::runtime::PosixRlimitType`].
    pub fn from(value: impl Serialize) -> Result<Self> {
        parse_oci(value)
            .map(Self)
            .context("Invalid container rlimits")
    }

    /// Load an OCI rlimits JSON array from a file using Tokio async I/O.
    pub async fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let json = tokio::fs::read_to_string(path)
            .await
            .with_context(|| format!("Failed to read container rlimits {}", path.display()))?;
        Self::from(json)
            .with_context(|| format!("Failed to parse container rlimits {}", path.display()))
    }

    /// Consume the wrapper and return the OCI process limits.
    pub fn into_inner(self) -> Vec<PosixRlimit> {
        self.0
    }
}

fn parse_oci<T: DeserializeOwned>(value: impl Serialize) -> Result<T> {
    let value = serde_json::to_value(value).context("Failed to serialize limit settings")?;
    let value = match value {
        Value::String(json) => {
            serde_json::from_str(&json).context("Failed to parse limits JSON")?
        }
        value => value,
    };
    serde_json::from_value(value).context("Limit settings do not match the OCI schema")
}

// No workload-specific ceilings. A mandatory PID limit would require a
// delegated PIDs controller even for callers that do not request limits.
pub(crate) static DEFAULT_LIMITS: LazyLock<LinuxResources> = LazyLock::new(LinuxResources::default);
