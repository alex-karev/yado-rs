// SPDX-License-Identifier: Apache-2.0
// Embedded policy: containers/common's seccomp.json (Apache-2.0).
// Copyright containers/common authors.
// Upstream: https://github.com/containers/common/blob/main/pkg/seccomp/seccomp.json
// Source SHA-256: a37993729fdc03beeb0f00c5e31954a1a4412f7624d4672258ac6f5bd44a0ccb

use std::{collections::HashSet, path::Path, sync::LazyLock};

use anyhow::{Context, Result, bail};
use oci_spec::runtime::{Arch, LinuxSeccomp};
use serde_json::Value;

pub(crate) static DEFAULT_SECCOMP: LazyLock<LinuxSeccomp> = LazyLock::new(|| {
    let mut profile: Value = serde_json::from_str(include_str!("seccomp.json"))
        .expect("Bundled seccomp profile is valid JSON");
    let (architecture, native) = target_architecture();
    let native = serde_json::to_value(native).expect("Seccomp architecture is serializable");

    // Expand only the native architecture's map entry, not every host's ABIs.
    let arch_map = profile
        .as_object_mut()
        .expect("Bundled seccomp profile must be an object")
        .remove("archMap");
    let mut architectures = vec![native.clone()];
    if let Some(entry) = arch_map
        .as_ref()
        .and_then(Value::as_array)
        .and_then(|entries| entries.iter().find(|entry| entry["architecture"] == native))
    {
        if let Some(subarchitectures) = entry["subArchitectures"].as_array() {
            architectures.extend(subarchitectures.iter().cloned());
        }
    }
    profile["architectures"] = Value::Array(architectures);
    profile.as_object_mut().unwrap().remove("defaultErrno");

    profile["syscalls"]
        .as_array_mut()
        .expect("Bundled seccomp syscalls must be an array")
        .retain_mut(|rule| {
            let rule = rule
                .as_object_mut()
                .expect("Bundled seccomp rule must be an object");
            let includes = rule.remove("includes").unwrap_or(Value::Null);
            let excludes = rule.remove("excludes").unwrap_or(Value::Null);
            rule.remove("comment");
            rule.remove("errno");

            // Capability rules are reconstructed by apply_capabilities(), avoiding
            // unconditional grants or denials after stripping their conditions.
            if [&includes, &excludes].iter().any(|condition| {
                condition
                    .get("caps")
                    .and_then(Value::as_array)
                    .is_some_and(|caps| !caps.is_empty())
            }) {
                return false;
            }
            let matches_arch = |condition: &Value| {
                condition
                    .get("arches")
                    .and_then(Value::as_array)
                    .is_some_and(|arches| {
                        arches
                            .iter()
                            .any(|arch| arch.as_str() == Some(architecture))
                    })
            };
            let has_included_arches = includes
                .get("arches")
                .and_then(Value::as_array)
                .is_some_and(|arches| !arches.is_empty());
            (!has_included_arches || matches_arch(&includes)) && !matches_arch(&excludes)
        });
    serde_json::from_value(profile).expect("Bundled OCI seccomp profile is valid")
});

/// Read an OCI profile, optionally overlaying the current profile.
pub(crate) async fn load_seccomp(path: &Path, base: Option<&LinuxSeccomp>) -> Result<LinuxSeccomp> {
    let bytes = tokio::fs::read(path)
        .await
        .with_context(|| format!("Failed to read seccomp profile {}", path.display()))?;
    let mut patch: Value = serde_json::from_slice(&bytes)
        .with_context(|| format!("Failed to parse seccomp profile {}", path.display()))?;
    let fields = patch
        .as_object_mut()
        .context("Seccomp profile must be a JSON object")?;
    // serde otherwise silently ignores conditions, potentially granting syscalls
    // that the author intended to allow only for certain capabilities or ABIs.
    if fields.contains_key("archMap")
        || fields
            .get("syscalls")
            .and_then(Value::as_array)
            .is_some_and(|rules| {
                rules.iter().any(|rule| {
                    ["includes", "excludes"].iter().any(|key| {
                        rule.get(key).is_some_and(|value| {
                            !value.is_null()
                                && value.as_object().is_none_or(|object| !object.is_empty())
                        })
                    })
                })
            })
    {
        bail!("User seccomp profiles must use OCI format; resolve Docker/Podman conditions first");
    }
    let profile = if let Some(base) = base {
        let mut profile =
            serde_json::to_value(base).context("Failed to serialize current seccomp profile")?;
        if let Some(Value::Array(rules)) = fields.get("syscalls") {
            if !rules.is_empty() {
                let mut names = HashSet::new();
                for rule in rules {
                    for name in rule
                        .get("names")
                        .and_then(Value::as_array)
                        .context("Seccomp syscall rule must contain a names array")?
                    {
                        names.insert(
                            name.as_str()
                                .context("Seccomp syscall names must be strings")?
                                .to_owned(),
                        );
                    }
                }
                let mut retained = Vec::new();
                if let Some(existing) = profile["syscalls"].as_array() {
                    for rule in existing {
                        let mut rule = rule.clone();
                        if let Some(existing_names) = rule["names"].as_array_mut() {
                            existing_names.retain(|name| {
                                name.as_str().is_some_and(|name| !names.contains(name))
                            });
                            if !existing_names.is_empty() {
                                retained.push(rule);
                            }
                        }
                    }
                }
                retained.extend(rules.iter().cloned());
                fields.insert("syscalls".into(), Value::Array(retained));
            }
        }
        merge_profile(&mut profile, patch);
        profile
    } else {
        patch
    };
    // Explicit nulls clear optional fields, but cannot clear required OCI fields.
    serde_json::from_value(profile)
        .with_context(|| format!("Invalid OCI seccomp profile {}", path.display()))
}

// Object fields merge recursively; null removes a field and arrays replace it.
// load_seccomp handles syscall rule merging before this generic merge.
fn merge_profile(base: &mut Value, patch: Value) {
    if let Value::Object(fields) = patch {
        if !base.is_object() {
            *base = Value::Object(Default::default());
        }
        let base = base.as_object_mut().unwrap();
        for (key, value) in fields {
            if value.is_null() {
                base.remove(&key);
            } else {
                merge_profile(base.entry(key).or_insert(Value::Null), value);
            }
        }
    } else {
        *base = patch;
    }
}

// Podman uses Go architecture names; OCI uses libseccomp architecture tokens.
fn target_architecture() -> (&'static str, Arch) {
    use Arch::*;
    match std::env::consts::ARCH {
        "x86_64" if cfg!(target_pointer_width = "32") => ("x32", ScmpArchX32),
        "x86_64" => ("amd64", ScmpArchX86_64),
        "x86" => ("x86", ScmpArchX86),
        "aarch64" => ("arm64", ScmpArchAarch64),
        "arm" => ("arm", ScmpArchArm),
        "powerpc" => ("ppc", ScmpArchPpc),
        "powerpc64" if cfg!(target_endian = "little") => ("ppc64le", ScmpArchPpc64le),
        "powerpc64" => ("ppc64", ScmpArchPpc64),
        "mips" if cfg!(target_endian = "little") => ("mipsle", ScmpArchMipsel),
        "mips" => ("mips", ScmpArchMips),
        "mips64" if cfg!(target_pointer_width = "32") && cfg!(target_endian = "little") => {
            ("mips64p32le", ScmpArchMipsel64n32)
        }
        "mips64" if cfg!(target_pointer_width = "32") => ("mips64p32", ScmpArchMips64n32),
        "mips64" if cfg!(target_endian = "little") => ("mips64le", ScmpArchMipsel64),
        "mips64" => ("mips64", ScmpArchMips64),
        "s390x" => ("s390x", ScmpArchS390x),
        "riscv64" => ("riscv64", ScmpArchRiscv64),
        other => (other, ScmpArchNative),
    }
}
