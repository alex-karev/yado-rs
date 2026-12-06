// SPDX-License-Identifier: Apache-2.0
// Derived from containers/common's seccomp.json (Apache-2.0).
// Copyright containers/common authors.
// Upstream: https://github.com/containers/common/blob/main/pkg/seccomp/seccomp.json
// Local source SHA-256: a37993729fdc03beeb0f00c5e31954a1a4412f7624d4672258ac6f5bd44a0ccb
// Changes: native architecture only; capability rules handled separately when
// capabilities are configured. No Podman profile parser is required.

use oci_spec::runtime::{
    LinuxSeccomp, LinuxSeccompAction, LinuxSeccompArgBuilder, LinuxSeccompOperator, LinuxSyscall,
};

// OCI types own Vecs and cannot represent this nonempty profile as a Rust const.
// Keep its data borrowed and const, then allocate the OCI representation per builder.
pub(crate) struct Profile {
    default_action: LinuxSeccompAction,
    default_errno: u32,
    rules: &'static [Rule],
}

pub(super) struct Rule {
    pub(super) names: &'static [&'static str],
    pub(super) action: LinuxSeccompAction,
    pub(super) errno: Option<u32>,
    pub(super) args: &'static [(usize, u64, u64, LinuxSeccompOperator)],
}

pub(crate) const DEFAULT_SECCOMP: Profile = Profile {
    default_action: LinuxSeccompAction::ScmpActErrno,
    default_errno: 38, // ENOSYS: permits libc fallbacks for newer syscalls.
    rules: &[
        Rule {
            names: &[
                "bdflush",
                "cachestat",
                "futex_requeue",
                "futex_wait",
                "futex_waitv",
                "futex_wake",
                "io_pgetevents",
                "io_pgetevents_time64",
                "kexec_file_load",
                "kexec_load",
                "map_shadow_stack",
                "migrate_pages",
                "move_pages",
                "nfsservctl",
                "nice",
                "oldfstat",
                "oldlstat",
                "oldolduname",
                "oldstat",
                "olduname",
                "pciconfig_iobase",
                "pciconfig_read",
                "pciconfig_write",
                "sgetmask",
                "ssetmask",
                "swapoff",
                "swapon",
                "syscall",
                "sysfs",
                "uselib",
                "userfaultfd",
                "ustat",
                "vm86",
                "vm86old",
                "vmsplice",
            ],
            action: LinuxSeccompAction::ScmpActErrno,
            errno: Some(1),
            args: &[],
        },
        Rule {
            names: &[
                "_llseek",
                "_newselect",
                "accept",
                "accept4",
                "access",
                "adjtimex",
                "alarm",
                "bind",
                "brk",
                "capget",
                "capset",
                "chdir",
                "chmod",
                "chown",
                "chown32",
                "clock_adjtime",
                "clock_adjtime64",
                "clock_getres",
                "clock_getres_time64",
                "clock_gettime",
                "clock_gettime64",
                "clock_nanosleep",
                "clock_nanosleep_time64",
                "clone",
                "clone3",
                "close",
                "close_range",
                "connect",
                "copy_file_range",
                "creat",
                "dup",
                "dup2",
                "dup3",
                "epoll_create",
                "epoll_create1",
                "epoll_ctl",
                "epoll_ctl_old",
                "epoll_pwait",
                "epoll_pwait2",
                "epoll_wait",
                "epoll_wait_old",
                "eventfd",
                "eventfd2",
                "execve",
                "execveat",
                "exit",
                "exit_group",
                "faccessat",
                "faccessat2",
                "fadvise64",
                "fadvise64_64",
                "fallocate",
                "fanotify_mark",
                "fchdir",
                "fchmod",
                "fchmodat",
                "fchmodat2",
                "fchown",
                "fchown32",
                "fchownat",
                "fcntl",
                "fcntl64",
                "fdatasync",
                "fgetxattr",
                "flistxattr",
                "flock",
                "fork",
                "fremovexattr",
                "fsconfig",
                "fsetxattr",
                "fsmount",
                "fsopen",
                "fspick",
                "fstat",
                "fstat64",
                "fstatat64",
                "fstatfs",
                "fstatfs64",
                "fsync",
                "ftruncate",
                "ftruncate64",
                "futex",
                "futex_time64",
                "futimesat",
                "get_mempolicy",
                "get_robust_list",
                "get_thread_area",
                "getcpu",
                "getcwd",
                "getdents",
                "getdents64",
                "getegid",
                "getegid32",
                "geteuid",
                "geteuid32",
                "getgid",
                "getgid32",
                "getgroups",
                "getgroups32",
                "getitimer",
                "getpeername",
                "getpgid",
                "getpgrp",
                "getpid",
                "getppid",
                "getpriority",
                "getrandom",
                "getresgid",
                "getresgid32",
                "getresuid",
                "getresuid32",
                "getrlimit",
                "getrusage",
                "getsid",
                "getsockname",
                "getsockopt",
                "gettid",
                "gettimeofday",
                "getuid",
                "getuid32",
                "getxattr",
                "inotify_add_watch",
                "inotify_init",
                "inotify_init1",
                "inotify_rm_watch",
                "io_cancel",
                "io_destroy",
                "io_getevents",
                "io_setup",
                "io_submit",
                "ioctl",
                "ioprio_get",
                "ioprio_set",
                "ipc",
                "keyctl",
                "kill",
                "landlock_add_rule",
                "landlock_create_ruleset",
                "landlock_restrict_self",
                "lchown",
                "lchown32",
                "lgetxattr",
                "link",
                "linkat",
                "listen",
                "listxattr",
                "llistxattr",
                "lremovexattr",
                "lseek",
                "lsetxattr",
                "lstat",
                "lstat64",
                "madvise",
                "mbind",
                "membarrier",
                "memfd_create",
                "memfd_secret",
                "mincore",
                "mkdir",
                "mkdirat",
                "mknod",
                "mknodat",
                "mlock",
                "mlock2",
                "mlockall",
                "mmap",
                "mmap2",
                "mount",
                "mount_setattr",
                "move_mount",
                "mprotect",
                "mq_getsetattr",
                "mq_notify",
                "mq_open",
                "mq_timedreceive",
                "mq_timedreceive_time64",
                "mq_timedsend",
                "mq_timedsend_time64",
                "mq_unlink",
                "mremap",
                "msgctl",
                "msgget",
                "msgrcv",
                "msgsnd",
                "msync",
                "munlock",
                "munlockall",
                "munmap",
                "name_to_handle_at",
                "nanosleep",
                "newfstatat",
                "open",
                "open_tree",
                "openat",
                "openat2",
                "pause",
                "pidfd_getfd",
                "pidfd_open",
                "pidfd_send_signal",
                "pipe",
                "pipe2",
                "pivot_root",
                "pkey_alloc",
                "pkey_free",
                "pkey_mprotect",
                "poll",
                "ppoll",
                "ppoll_time64",
                "prctl",
                "pread64",
                "preadv",
                "preadv2",
                "prlimit64",
                "process_mrelease",
                "process_vm_readv",
                "process_vm_writev",
                "pselect6",
                "pselect6_time64",
                "ptrace",
                "pwrite64",
                "pwritev",
                "pwritev2",
                "read",
                "readahead",
                "readlink",
                "readlinkat",
                "readv",
                "reboot",
                "recv",
                "recvfrom",
                "recvmmsg",
                "recvmmsg_time64",
                "recvmsg",
                "remap_file_pages",
                "removexattr",
                "rename",
                "renameat",
                "renameat2",
                "restart_syscall",
                "rmdir",
                "rseq",
                "rt_sigaction",
                "rt_sigpending",
                "rt_sigprocmask",
                "rt_sigqueueinfo",
                "rt_sigreturn",
                "rt_sigsuspend",
                "rt_sigtimedwait",
                "rt_sigtimedwait_time64",
                "rt_tgsigqueueinfo",
                "sched_get_priority_max",
                "sched_get_priority_min",
                "sched_getaffinity",
                "sched_getattr",
                "sched_getparam",
                "sched_getscheduler",
                "sched_rr_get_interval",
                "sched_rr_get_interval_time64",
                "sched_setaffinity",
                "sched_setattr",
                "sched_setparam",
                "sched_setscheduler",
                "sched_yield",
                "seccomp",
                "select",
                "semctl",
                "semget",
                "semop",
                "semtimedop",
                "semtimedop_time64",
                "send",
                "sendfile",
                "sendfile64",
                "sendmmsg",
                "sendmsg",
                "sendto",
                "set_mempolicy",
                "set_robust_list",
                "set_thread_area",
                "set_tid_address",
                "setfsgid",
                "setfsgid32",
                "setfsuid",
                "setfsuid32",
                "setgid",
                "setgid32",
                "setgroups",
                "setgroups32",
                "setitimer",
                "setns",
                "setpgid",
                "setpriority",
                "setregid",
                "setregid32",
                "setresgid",
                "setresgid32",
                "setresuid",
                "setresuid32",
                "setreuid",
                "setreuid32",
                "setrlimit",
                "setsid",
                "setsockopt",
                "setuid",
                "setuid32",
                "setxattr",
                "shmat",
                "shmctl",
                "shmdt",
                "shmget",
                "shutdown",
                "sigaltstack",
                "signal",
                "signalfd",
                "signalfd4",
                "sigprocmask",
                "sigreturn",
                "socketcall",
                "socketpair",
                "splice",
                "stat",
                "stat64",
                "statfs",
                "statfs64",
                "statx",
                "symlink",
                "symlinkat",
                "sync",
                "sync_file_range",
                "syncfs",
                "sysinfo",
                "syslog",
                "tee",
                "tgkill",
                "time",
                "timer_create",
                "timer_delete",
                "timer_getoverrun",
                "timer_gettime",
                "timer_gettime64",
                "timer_settime",
                "timer_settime64",
                "timerfd_create",
                "timerfd_gettime",
                "timerfd_gettime64",
                "timerfd_settime",
                "timerfd_settime64",
                "times",
                "tkill",
                "truncate",
                "truncate64",
                "ugetrlimit",
                "umask",
                "umount",
                "umount2",
                "uname",
                "unlink",
                "unlinkat",
                "unshare",
                "utime",
                "utimensat",
                "utimensat_time64",
                "utimes",
                "vfork",
                "wait4",
                "waitid",
                "waitpid",
                "write",
                "writev",
            ],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[],
        },
        Rule {
            names: &["personality"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[(0, 0, 0, LinuxSeccompOperator::ScmpCmpEq)],
        },
        Rule {
            names: &["personality"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[(0, 8, 0, LinuxSeccompOperator::ScmpCmpEq)],
        },
        Rule {
            names: &["personality"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[(0, 131072, 0, LinuxSeccompOperator::ScmpCmpEq)],
        },
        Rule {
            names: &["personality"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[(0, 131080, 0, LinuxSeccompOperator::ScmpCmpEq)],
        },
        Rule {
            names: &["personality"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[(0, 4294967295, 0, LinuxSeccompOperator::ScmpCmpEq)],
        },
        #[cfg(any(target_arch = "powerpc64"))]
        Rule {
            names: &["sync_file_range2", "swapcontext"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[],
        },
        #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
        Rule {
            names: &[
                "arm_fadvise64_64",
                "arm_sync_file_range",
                "breakpoint",
                "cacheflush",
                "set_tls",
                "sync_file_range2",
            ],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[],
        },
        #[cfg(any(target_arch = "x86_64"))]
        Rule {
            names: &["arch_prctl"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[],
        },
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        Rule {
            names: &["modify_ldt"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[],
        },
        #[cfg(any(target_arch = "s390x"))]
        Rule {
            names: &[
                "s390_pci_mmio_read",
                "s390_pci_mmio_write",
                "s390_runtime_instr",
            ],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[],
        },
        #[cfg(any(target_arch = "riscv64"))]
        Rule {
            names: &["riscv_flush_icache"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[],
        },
        Rule {
            names: &["open_by_handle_at"],
            action: LinuxSeccompAction::ScmpActErrno,
            errno: Some(1),
            args: &[],
        },
        Rule {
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
        Rule {
            names: &["chroot"],
            action: LinuxSeccompAction::ScmpActErrno,
            errno: Some(1),
            args: &[],
        },
        Rule {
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
        Rule {
            names: &["acct"],
            action: LinuxSeccompAction::ScmpActErrno,
            errno: Some(1),
            args: &[],
        },
        Rule {
            names: &["kcmp", "process_madvise"],
            action: LinuxSeccompAction::ScmpActErrno,
            errno: Some(1),
            args: &[],
        },
        Rule {
            names: &["ioperm", "iopl"],
            action: LinuxSeccompAction::ScmpActErrno,
            errno: Some(1),
            args: &[],
        },
        Rule {
            names: &["clock_settime", "clock_settime64", "settimeofday", "stime"],
            action: LinuxSeccompAction::ScmpActErrno,
            errno: Some(1),
            args: &[],
        },
        Rule {
            names: &["vhangup"],
            action: LinuxSeccompAction::ScmpActErrno,
            errno: Some(1),
            args: &[],
        },
        Rule {
            names: &["socket"],
            action: LinuxSeccompAction::ScmpActErrno,
            errno: Some(22),
            args: &[
                (0, 16, 0, LinuxSeccompOperator::ScmpCmpEq),
                (2, 9, 0, LinuxSeccompOperator::ScmpCmpEq),
            ],
        },
        Rule {
            names: &["socket"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[(2, 9, 0, LinuxSeccompOperator::ScmpCmpNe)],
        },
        Rule {
            names: &["socket"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[(0, 16, 0, LinuxSeccompOperator::ScmpCmpNe)],
        },
        Rule {
            names: &["socket"],
            action: LinuxSeccompAction::ScmpActAllow,
            errno: None,
            args: &[(2, 9, 0, LinuxSeccompOperator::ScmpCmpNe)],
        },
        Rule {
            names: &["bpf"],
            action: LinuxSeccompAction::ScmpActErrno,
            errno: Some(1),
            args: &[],
        },
        Rule {
            names: &["perf_event_open"],
            action: LinuxSeccompAction::ScmpActErrno,
            errno: Some(1),
            args: &[],
        },
    ],
};

impl Profile {
    pub(crate) fn to_oci(&self) -> LinuxSeccomp {
        let mut profile = LinuxSeccomp::default();
        profile.set_default_action(self.default_action);
        profile.set_default_errno_ret(Some(self.default_errno));
        // Omit architectures: libseccomp uses the native architecture.
        profile.set_syscalls(Some(self.rules.iter().map(Rule::to_oci).collect()));
        profile
    }
}

impl Rule {
    pub(super) fn to_oci(&self) -> LinuxSyscall {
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

/// All capability sets for the privileged preset.
pub(crate) fn all_capabilities() -> oci_spec::runtime::LinuxCapabilities {
    use oci_spec::runtime::{Capabilities, Capability::*, LinuxCapabilities};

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ContainerBuilder, ContainerSource};

    #[test]
    fn default_policy_is_conservative() {
        let profile = DEFAULT_SECCOMP.to_oci();
        assert_eq!(profile.default_action(), LinuxSeccompAction::ScmpActErrno);
        assert_eq!(profile.default_errno_ret(), Some(38));
        let rules = profile.syscalls().as_ref().unwrap();
        for name in ["read", "write", "execve"] {
            assert!(
                rules
                    .iter()
                    .any(|rule| rule.action() == LinuxSeccompAction::ScmpActAllow
                        && rule.names().iter().any(|entry| entry == name))
            );
        }
        for name in ["bpf", "perf_event_open"] {
            assert!(
                !rules
                    .iter()
                    .any(|rule| rule.action() == LinuxSeccompAction::ScmpActAllow
                        && rule.names().iter().any(|entry| entry == name))
            );
        }
    }

    #[test]
    fn builder_edits_an_independent_default() {
        let source = || ContainerSource::Rootfs("unused".into());
        let _builder = ContainerBuilder::new(source())
            .seccomp(|profile| {
                assert_eq!(profile.default_errno_ret(), Some(38));
                profile.set_default_errno_ret(Some(1));
            })
            .seccomp(|profile| assert_eq!(profile.default_errno_ret(), Some(1)));
        let _other = ContainerBuilder::new(source())
            .seccomp(|profile| assert_eq!(profile.default_errno_ret(), Some(38)));
    }
}
