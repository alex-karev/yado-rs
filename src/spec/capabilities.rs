// SPDX-License-Identifier: Apache-2.0
// Capability-dependent rules derived from the same containers/common policy
// attributed in seccomp.rs. No runtime parsing or Podman dependency.

use anyhow::Result;
use oci_spec::runtime::{
    Capabilities, Capability, LinuxCapabilities, LinuxSeccomp, LinuxSeccompAction,
    LinuxSeccompArgBuilder, LinuxSeccompOperator, LinuxSyscall,
};

/// Parse a capability name, ignoring case, surrounding whitespace and `CAP_`.
pub(crate) fn parse_capability(name: &str) -> Result<Capability> {
    let normalized = name.trim().to_ascii_uppercase();
    let normalized = normalized.strip_prefix("CAP_").unwrap_or(&normalized);
    normalized
        .parse()
        .map_err(|_| anyhow::anyhow!("Unknown capability: {name:?}"))
}

/// Podman-style defaults, independent of the supplied OCI bundle.
pub(crate) const DEFAULT_CAPABILITIES: [Capability; 11] = [
    Capability::Chown,
    Capability::DacOverride,
    Capability::Fowner,
    Capability::Fsetid,
    Capability::Kill,
    Capability::NetBindService,
    Capability::Setfcap,
    Capability::Setgid,
    Capability::Setpcap,
    Capability::Setuid,
    Capability::SysChroot,
];

pub(crate) fn default_capabilities() -> LinuxCapabilities {
    let defaults: Capabilities = DEFAULT_CAPABILITIES.into_iter().collect();
    let mut capabilities = LinuxCapabilities::default();
    capabilities.set_bounding(Some(defaults.clone()));
    capabilities.set_permitted(Some(defaults.clone()));
    capabilities.set_effective(Some(defaults));
    capabilities.set_inheritable(Some(Capabilities::new()));
    capabilities.set_ambient(Some(Capabilities::new()));
    capabilities
}

/// All capability sets for the privileged preset.
pub(crate) fn all_capabilities() -> LinuxCapabilities {
    use Capability::*;

    let all: Capabilities = [
        AuditControl,
        AuditRead,
        AuditWrite,
        BlockSuspend,
        Bpf,
        CheckpointRestore,
        Chown,
        DacOverride,
        DacReadSearch,
        Fowner,
        Fsetid,
        IpcLock,
        IpcOwner,
        Kill,
        Lease,
        LinuxImmutable,
        MacAdmin,
        MacOverride,
        Mknod,
        NetAdmin,
        NetBindService,
        NetBroadcast,
        NetRaw,
        Perfmon,
        Setgid,
        Setfcap,
        Setpcap,
        Setuid,
        SysAdmin,
        SysBoot,
        SysChroot,
        SysModule,
        SysNice,
        SysPacct,
        SysPtrace,
        SysRawio,
        SysResource,
        SysTime,
        SysTtyConfig,
        Syslog,
        WakeAlarm,
    ]
    .into_iter()
    .collect();
    let mut capabilities = LinuxCapabilities::default();
    capabilities.set_bounding(Some(all.clone()));
    capabilities.set_permitted(Some(all.clone()));
    capabilities.set_effective(Some(all.clone()));
    capabilities.set_inheritable(Some(all.clone()));
    capabilities.set_ambient(Some(all));
    capabilities
}

struct CapabilityRule {
    required: &'static [Capability],
    excluded: &'static [Capability],
    rule: Rule,
}

const RULES: &[CapabilityRule] = &[
    CapabilityRule {
        required: &[Capability::DacReadSearch],
        excluded: &[],
        rule: Rule {
            names: &["open_by_handle_at"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[],
        },
    },
    CapabilityRule {
        required: &[],
        excluded: &[Capability::DacReadSearch],
        rule: Rule {
            names: &["open_by_handle_at"],
            action: LinuxSeccompAction::ScmpActErrno,
            errno: Some(1),
            args: &[],
        },
    },
    CapabilityRule {
        required: &[Capability::SysAdmin],
        excluded: &[],
        rule: Rule {
            names: &[
                "bpf",
                "fanotify_init",
                "lookup_dcookie",
                "quotactl",
                "quotactl_fd",
                "setdomainname",
                "sethostname",
                "setns",
            ],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[],
        },
    },
    CapabilityRule {
        required: &[],
        excluded: &[Capability::SysAdmin],
        rule: Rule {
            names: &[
                "fanotify_init",
                "lookup_dcookie",
                "perf_event_open",
                "quotactl",
                "quotactl_fd",
                "setdomainname",
                "sethostname",
                "setns",
            ],
            action: LinuxSeccompAction::ScmpActErrno,
            errno: Some(1),
            args: &[],
        },
    },
    CapabilityRule {
        required: &[Capability::SysChroot],
        excluded: &[],
        rule: Rule {
            names: &["chroot"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[],
        },
    },
    CapabilityRule {
        required: &[],
        excluded: &[Capability::SysChroot],
        rule: Rule {
            names: &["chroot"],
            action: LinuxSeccompAction::ScmpActErrno,
            errno: Some(1),
            args: &[],
        },
    },
    CapabilityRule {
        required: &[Capability::SysModule],
        excluded: &[],
        rule: Rule {
            names: &[
                "delete_module",
                "finit_module",
                "init_module",
                "query_module",
            ],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[],
        },
    },
    CapabilityRule {
        required: &[],
        excluded: &[Capability::SysModule],
        rule: Rule {
            names: &[
                "delete_module",
                "finit_module",
                "init_module",
                "query_module",
            ],
            action: LinuxSeccompAction::ScmpActErrno,
            errno: Some(1),
            args: &[],
        },
    },
    CapabilityRule {
        required: &[Capability::SysPacct],
        excluded: &[],
        rule: Rule {
            names: &["acct"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[],
        },
    },
    CapabilityRule {
        required: &[],
        excluded: &[Capability::SysPacct],
        rule: Rule {
            names: &["acct"],
            action: LinuxSeccompAction::ScmpActErrno,
            errno: Some(1),
            args: &[],
        },
    },
    CapabilityRule {
        required: &[Capability::SysPtrace],
        excluded: &[],
        rule: Rule {
            names: &["kcmp", "process_madvise"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[],
        },
    },
    CapabilityRule {
        required: &[],
        excluded: &[Capability::SysPtrace],
        rule: Rule {
            names: &["kcmp", "process_madvise"],
            action: LinuxSeccompAction::ScmpActErrno,
            errno: Some(1),
            args: &[],
        },
    },
    CapabilityRule {
        required: &[Capability::SysRawio],
        excluded: &[],
        rule: Rule {
            names: &["ioperm", "iopl"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[],
        },
    },
    CapabilityRule {
        required: &[],
        excluded: &[Capability::SysRawio],
        rule: Rule {
            names: &["ioperm", "iopl"],
            action: LinuxSeccompAction::ScmpActErrno,
            errno: Some(1),
            args: &[],
        },
    },
    CapabilityRule {
        required: &[Capability::SysTime],
        excluded: &[],
        rule: Rule {
            names: &["clock_settime", "clock_settime64", "settimeofday", "stime"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[],
        },
    },
    CapabilityRule {
        required: &[],
        excluded: &[Capability::SysTime],
        rule: Rule {
            names: &["clock_settime", "clock_settime64", "settimeofday", "stime"],
            action: LinuxSeccompAction::ScmpActErrno,
            errno: Some(1),
            args: &[],
        },
    },
    CapabilityRule {
        required: &[Capability::SysTtyConfig],
        excluded: &[],
        rule: Rule {
            names: &["vhangup"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[],
        },
    },
    CapabilityRule {
        required: &[],
        excluded: &[Capability::SysTtyConfig],
        rule: Rule {
            names: &["vhangup"],
            action: LinuxSeccompAction::ScmpActErrno,
            errno: Some(1),
            args: &[],
        },
    },
    CapabilityRule {
        required: &[],
        excluded: &[Capability::AuditWrite],
        rule: Rule {
            names: &["socket"],
            action: LinuxSeccompAction::ScmpActErrno,
            errno: Some(22),
            args: &[
                (0, 16, 0, LinuxSeccompOperator::ScmpCmpEq),
                (2, 9, 0, LinuxSeccompOperator::ScmpCmpEq),
            ],
        },
    },
    CapabilityRule {
        required: &[],
        excluded: &[Capability::AuditWrite],
        rule: Rule {
            names: &["socket"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[(2, 9, 0, LinuxSeccompOperator::ScmpCmpNe)],
        },
    },
    CapabilityRule {
        required: &[],
        excluded: &[Capability::AuditWrite],
        rule: Rule {
            names: &["socket"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[(0, 16, 0, LinuxSeccompOperator::ScmpCmpNe)],
        },
    },
    CapabilityRule {
        required: &[],
        excluded: &[Capability::AuditWrite],
        rule: Rule {
            names: &["socket"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[(2, 9, 0, LinuxSeccompOperator::ScmpCmpNe)],
        },
    },
    CapabilityRule {
        required: &[Capability::AuditWrite],
        excluded: &[],
        rule: Rule {
            names: &["socket"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[],
        },
    },
    CapabilityRule {
        required: &[],
        excluded: &[Capability::SysAdmin, Capability::Bpf],
        rule: Rule {
            names: &["bpf"],
            action: LinuxSeccompAction::ScmpActErrno,
            errno: Some(1),
            args: &[],
        },
    },
    CapabilityRule {
        required: &[Capability::Bpf],
        excluded: &[],
        rule: Rule {
            names: &["bpf"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[],
        },
    },
    CapabilityRule {
        required: &[],
        excluded: &[Capability::SysAdmin, Capability::Bpf],
        rule: Rule {
            names: &["perf_event_open"],
            action: LinuxSeccompAction::ScmpActErrno,
            errno: Some(1),
            args: &[],
        },
    },
    CapabilityRule {
        required: &[Capability::Perfmon],
        excluded: &[],
        rule: Rule {
            names: &["perf_event_open"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[],
        },
    },
];

// Sync only exact bundled capability rules, preserving unrelated custom rules.
// A later explicit seccomp edit can override these decisions.
pub(crate) fn apply_capabilities(profile: &mut LinuxSeccomp, capabilities: &LinuxCapabilities) {
    let empty = Capabilities::new();
    let bounding = capabilities.bounding().as_ref().unwrap_or(&empty);
    let mut rules = profile.syscalls().clone().unwrap_or_default();
    let managed: Vec<_> = RULES.iter().map(|entry| entry.rule.to_oci()).collect();
    rules.retain(|rule| !managed.contains(rule));
    for (entry, rule) in RULES.iter().zip(managed) {
        if entry.required.iter().all(|cap| bounding.contains(cap))
            && !entry.excluded.iter().any(|cap| bounding.contains(cap))
        {
            rules.push(rule);
        }
    }
    profile.set_syscalls(Some(rules));
}

struct Rule {
    names: &'static [&'static str],
    action: LinuxSeccompAction,
    errno: Option<u32>,
    args: &'static [(usize, u64, u64, LinuxSeccompOperator)],
}

impl Rule {
    fn to_oci(&self) -> LinuxSyscall {
        let mut syscall = LinuxSyscall::default();
        syscall.set_names(self.names.iter().map(|name| (*name).to_owned()).collect());
        syscall.set_action(self.action);
        syscall.set_errno_ret(self.errno);
        if !self.args.is_empty() {
            syscall.set_args(Some(
                self.args
                    .iter()
                    .map(|&(index, value, value_two, op)| {
                        LinuxSeccompArgBuilder::default()
                            .index(index)
                            .value(value)
                            .value_two(value_two)
                            .op(op)
                            .build()
                            .expect("Bundled seccomp argument is valid")
                    })
                    .collect(),
            ));
        }
        syscall
    }
}
