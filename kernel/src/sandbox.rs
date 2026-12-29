//! The kernel's own sandbox.
//!
//! Mods cannot reach the operating system: WebAssembly gives them no way to.
//! This is the second wall, for the day the first one has a hole (a bug in the
//! WebAssembly runtime, in the HTTP or TLS code). It takes away from the
//! kernel process itself what a running web server does not need:
//!
//! - **Files** (Landlock): reading below the web root and writing in the log
//!   directory, nothing else. No program can be executed.
//! - **Network** (Landlock): listening on the configured ports and connecting
//!   to the ports of the `proxy_pass` backends, nothing else.
//! - **System calls** (seccomp): the ones in [`ALLOWED`]; every other one
//!   fails with `EPERM`. Memory cannot be made executable any more, so code
//!   that was not there at startup cannot be run.
//! - No new privileges: set-user-ID programs and file capabilities give
//!   nothing, and signals reach no process outside.
//!
//! It is entered once, on the main thread: after everything that needs more
//! has been done (configuration and certificates read, mods compiled, backend
//! names resolved) and before the first thread starts, the first socket
//! listens and the first instruction of a mod runs. Every thread inherits it
//! and nothing can take it off again.

use std::collections::BTreeMap;
use std::path::PathBuf;

use landlock::{
    ABI, Access, AccessFs, AccessNet, LandlockStatus, NetPort, PathBeneath, PathFd, Ruleset,
    RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope,
};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};

/// The newest Landlock version whose rules this file was written and tested
/// for. A newer kernel enforces these; an older one enforces what it knows.
const LANDLOCK: ABI = ABI::V6;
/// Landlock restricts TCP from this version on (Linux 6.7).
const LANDLOCK_NET: ABI = ABI::V4;

/// What the kernel still needs from the operating system once it serves.
#[derive(Debug, Default)]
pub struct Plan {
    /// Directories it reads files below (the web root).
    pub read: Vec<PathBuf>,
    /// The directory of the log file: files are written, created, renamed
    /// and removed there.
    pub write: Option<PathBuf>,
    /// TCP ports it listens on.
    pub listen: Vec<u16>,
    /// TCP ports it connects to (the `proxy_pass` backends).
    pub connect: Vec<u16>,
}

/// What the running system enforces of the sandbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    pub files: bool,
    pub network: bool,
    pub syscalls: bool,
}

impl Report {
    pub fn complete(self) -> bool {
        self.files && self.network && self.syscalls
    }

    /// What is missing, for the log.
    pub fn missing(self) -> Vec<&'static str> {
        let parts = [
            (self.files, "files (Landlock, Linux 5.13)"),
            (self.network, "network (Landlock, Linux 6.7)"),
            (self.syscalls, "system calls (seccomp)"),
        ];
        let missing = parts.iter().filter(|(enforced, _)| !enforced);
        missing.map(|(_, name)| *name).collect()
    }
}

/// Enters the sandbox. An error means the process is in an unknown state
/// between "free" and "confined" and must not go on.
pub fn enter(plan: &Plan) -> Result<Report, String> {
    // A thread that already runs would stay outside
    let threads = std::fs::read_dir("/proc/self/task").map_or(1, Iterator::count);
    if threads > 1 {
        return Err(format!(
            "the sandbox must be entered before threads start, {threads} are running"
        ));
    }
    let (files, network) = restrict_files_and_network(plan)?;
    let syscalls = restrict_syscalls()?;
    Ok(Report {
        files,
        network,
        syscalls,
    })
}

fn restrict_files_and_network(plan: &Plan) -> Result<(bool, bool), String> {
    let read = AccessFs::ReadFile | AccessFs::ReadDir;
    let write = AccessFs::WriteFile | AccessFs::MakeReg | AccessFs::RemoveFile | AccessFs::Truncate;
    let fail = |what: &str, error: &dyn std::fmt::Display| format!("sandbox: {what}: {error}");

    // Whatever the rules below do not allow is denied: every way to use a
    // file (executing one among them) and all TCP listening and connecting
    let mut ruleset = Ruleset::default()
        .handle_access(AccessFs::from_all(LANDLOCK))
        .and_then(|ruleset| ruleset.handle_access(AccessNet::BindTcp | AccessNet::ConnectTcp))
        .and_then(|ruleset| ruleset.scope(Scope::AbstractUnixSocket | Scope::Signal))
        .and_then(Ruleset::create)
        .map_err(|e| fail("cannot create the rules", &e))?;
    let dirs = plan.read.iter().map(|dir| (dir, read));
    for (dir, access) in dirs.chain(plan.write.iter().map(|dir| (dir, write))) {
        let fd = PathFd::new(dir).map_err(|e| fail(&dir.display().to_string(), &e))?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, access))
            .map_err(|e| fail(&dir.display().to_string(), &e))?;
    }
    let listen = plan.listen.iter().map(|port| (*port, AccessNet::BindTcp));
    let connect = plan
        .connect
        .iter()
        .map(|port| (*port, AccessNet::ConnectTcp));
    for (port, access) in listen.chain(connect) {
        ruleset = ruleset
            .add_rule(NetPort::new(port, access))
            .map_err(|e| fail(&format!("port {port}"), &e))?;
    }
    let status = ruleset
        .restrict_self()
        .map_err(|e| fail("cannot enter", &e))?;

    let files = status.ruleset != RulesetStatus::NotEnforced;
    let network = files
        && match status.landlock {
            LandlockStatus::Available { effective_abi, .. } => effective_abi >= LANDLOCK_NET,
            _ => false,
        };
    Ok((files, network))
}

/// The system calls of a running server, for any arguments. Found by tracing
/// the test suites (`strace -f`), then completed with the variants another C
/// library or kernel version uses for the same thing. What is not here and
/// not given a rule in [`syscall_filter`] fails with `EPERM`: starting
/// programs, tracing, mounting, datagram and raw sockets, and the rest.
const ALLOWED: &[i64] = &[
    // Files and sockets that are already open
    libc::SYS_read,
    libc::SYS_write,
    libc::SYS_readv,
    libc::SYS_writev,
    libc::SYS_pread64,
    libc::SYS_pwrite64,
    libc::SYS_preadv,
    libc::SYS_pwritev,
    libc::SYS_lseek,
    libc::SYS_close,
    libc::SYS_fstat,
    libc::SYS_fcntl,
    libc::SYS_fsync,
    libc::SYS_fdatasync,
    libc::SYS_ftruncate,
    // Files by name; Landlock decides which
    libc::SYS_openat,
    libc::SYS_openat2,
    libc::SYS_newfstatat,
    libc::SYS_statx,
    libc::SYS_renameat,
    libc::SYS_renameat2,
    libc::SYS_unlinkat,
    // Memory; mmap and mprotect are allowed below, without PROT_EXEC
    libc::SYS_munmap,
    libc::SYS_mremap,
    libc::SYS_madvise,
    libc::SYS_brk,
    // Threads
    libc::SYS_clone,
    libc::SYS_clone3,
    libc::SYS_exit,
    libc::SYS_exit_group,
    libc::SYS_futex,
    libc::SYS_set_robust_list,
    libc::SYS_set_tid_address,
    libc::SYS_rseq,
    libc::SYS_sched_yield,
    libc::SYS_sched_getaffinity,
    libc::SYS_gettid,
    libc::SYS_getpid,
    // Signals: shutdown, traps of mods, abort
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_sigaltstack,
    libc::SYS_restart_syscall,
    // Waiting for events
    libc::SYS_epoll_create1,
    libc::SYS_epoll_ctl,
    libc::SYS_epoll_pwait,
    libc::SYS_epoll_pwait2,
    libc::SYS_eventfd2,
    libc::SYS_ppoll,
    libc::SYS_pipe2,
    // Network; socket and socketpair are allowed below, for TCP only, and
    // Landlock decides the ports
    libc::SYS_bind,
    libc::SYS_listen,
    libc::SYS_accept4,
    libc::SYS_connect,
    libc::SYS_shutdown,
    libc::SYS_getsockname,
    libc::SYS_getpeername,
    libc::SYS_getsockopt,
    libc::SYS_setsockopt,
    libc::SYS_sendto,
    libc::SYS_recvfrom,
    // Time and randomness
    libc::SYS_clock_gettime,
    libc::SYS_clock_getres,
    libc::SYS_clock_nanosleep,
    libc::SYS_nanosleep,
    libc::SYS_gettimeofday,
    libc::SYS_getrandom,
];

/// The same things under the names older C libraries use, on the one
/// architecture that still has them.
#[cfg(target_arch = "x86_64")]
const ALLOWED_OLD_NAMES: &[i64] = &[
    libc::SYS_open,
    libc::SYS_stat,
    libc::SYS_lstat,
    libc::SYS_rename,
    libc::SYS_unlink,
    libc::SYS_poll,
    libc::SYS_epoll_wait,
    libc::SYS_pipe,
    libc::SYS_time,
];
#[cfg(not(target_arch = "x86_64"))]
const ALLOWED_OLD_NAMES: &[i64] = &[];

/// `prctl` is allowed for naming threads only.
const PR_SET_NAME: u64 = 15;

fn syscall_filter(arch: TargetArch) -> Result<BpfProgram, seccompiler::Error> {
    let arg = |index: u8, op: SeccompCmpOp, value: u64| {
        SeccompCondition::new(index, SeccompCmpArgLen::Dword, op, value)
    };
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for syscall in ALLOWED.iter().chain(ALLOWED_OLD_NAMES) {
        rules.insert(*syscall, Vec::new());
    }

    // No new executable memory. The code of the mods was compiled before.
    let no_exec = arg(2, SeccompCmpOp::MaskedEq(libc::PROT_EXEC as u64), 0)?;
    for syscall in [libc::SYS_mmap, libc::SYS_mprotect] {
        rules.insert(syscall, vec![SeccompRule::new(vec![no_exec.clone()])?]);
    }

    // TCP sockets, and the pair of local sockets the runtime wakes itself
    // with. Nothing that reaches a datagram, raw or netlink socket.
    let stream = arg(1, SeccompCmpOp::MaskedEq(0xF), libc::SOCK_STREAM as u64)?;
    let mut sockets = Vec::new();
    for family in [libc::AF_INET, libc::AF_INET6] {
        let family = arg(0, SeccompCmpOp::Eq, family as u64)?;
        sockets.push(SeccompRule::new(vec![family, stream.clone()])?);
    }
    rules.insert(libc::SYS_socket, sockets);
    let local = arg(0, SeccompCmpOp::Eq, libc::AF_UNIX as u64)?;
    rules.insert(
        libc::SYS_socketpair,
        vec![SeccompRule::new(vec![local, stream])?],
    );

    let set_name = arg(0, SeccompCmpOp::Eq, PR_SET_NAME)?;
    rules.insert(libc::SYS_prctl, vec![SeccompRule::new(vec![set_name])?]);

    // A signal to a thread of this process (abort), to no other process
    let this_process = arg(0, SeccompCmpOp::Eq, u64::from(std::process::id()))?;
    rules.insert(
        libc::SYS_tgkill,
        vec![SeccompRule::new(vec![this_process])?],
    );

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Errno(libc::EPERM as u32),
        SeccompAction::Allow,
        arch,
    )?;
    Ok(filter.try_into()?)
}

/// Installs the system call filter. `Ok(false)`: this kind of machine has none.
fn restrict_syscalls() -> Result<bool, String> {
    let Ok(arch) = TargetArch::try_from(std::env::consts::ARCH) else {
        return Ok(false);
    };
    let program = syscall_filter(arch).map_err(|e| format!("sandbox: system call filter: {e}"))?;
    match seccompiler::apply_filter(&program) {
        Ok(()) => Ok(true),
        // A kernel built without seccomp
        Err(seccompiler::Error::Prctl(error) | seccompiler::Error::Seccomp(error))
            if matches!(error.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) =>
        {
            Ok(false)
        }
        Err(error) => Err(format!("sandbox: system call filter: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_filter_compiles() {
        let Ok(arch) = TargetArch::try_from(std::env::consts::ARCH) else {
            return;
        };
        let program = syscall_filter(arch);
        assert!(program.is_ok(), "{:?}", program.err());
        let length = program.map_or(0, |program| program.len());
        assert!(length > ALLOWED.len() && length < 4096, "{length}");
    }

    #[test]
    fn nothing_dangerous_is_allowed_outright() {
        let never = [
            libc::SYS_execve,
            libc::SYS_execveat,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_chroot,
            libc::SYS_pivot_root,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_bpf,
            libc::SYS_perf_event_open,
            libc::SYS_io_uring_setup,
            libc::SYS_userfaultfd,
            libc::SYS_memfd_create,
            libc::SYS_init_module,
            libc::SYS_finit_module,
            libc::SYS_kexec_load,
            libc::SYS_reboot,
            libc::SYS_setuid,
            libc::SYS_setgid,
            libc::SYS_kill,
            libc::SYS_tgkill,
            libc::SYS_prctl,
            libc::SYS_mmap,
            libc::SYS_mprotect,
            libc::SYS_socket,
            libc::SYS_sendmsg,
            libc::SYS_ioctl,
            libc::SYS_seccomp,
            libc::SYS_pkey_mprotect,
            libc::SYS_open_by_handle_at,
            libc::SYS_keyctl,
            libc::SYS_add_key,
        ];
        for syscall in never {
            assert!(
                !ALLOWED.contains(&syscall) && !ALLOWED_OLD_NAMES.contains(&syscall),
                "system call {syscall} must not be allowed for any arguments"
            );
        }
    }

    #[test]
    fn a_report_names_what_is_missing() {
        let all = Report {
            files: true,
            network: true,
            syscalls: true,
        };
        assert!(all.complete() && all.missing().is_empty());
        let old_kernel = Report {
            network: false,
            ..all
        };
        assert!(!old_kernel.complete());
        assert_eq!(old_kernel.missing(), ["network (Landlock, Linux 6.7)"]);
    }
}
