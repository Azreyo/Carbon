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
//! - **System calls** (seccomp): the ones in [`ALLOWED`], and a few more for
//!   the arguments a server passes only ([`syscall_filter`]); every other
//!   one fails with `EPERM`. Memory cannot be made executable any more, so
//!   code that was not there at startup cannot be run.
//! - No new privileges: set-user-ID programs and file capabilities give
//!   nothing, and signals reach no process outside.
//!
//! It is entered once, on the main thread: after everything that needs more
//! has been done (configuration and certificates read, mods compiled, backend
//! names resolved) and before the first thread starts, the first socket
//! listens and the first instruction of a mod runs. Every thread inherits it
//! and nothing can take it off again.
//!
//! What the running system enforces of this comes back as a [`Report`]. An
//! older kernel enforces a part; `sandbox = required` starts only with all
//! of it.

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
/// Truncating a file needs the right to write it from this version on
/// (Linux 6.2).
const LANDLOCK_TRUNCATE: ABI = ABI::V3;
/// Landlock restricts TCP from this version on (Linux 6.7).
const LANDLOCK_NET: ABI = ABI::V4;
/// Landlock restricts commands to device files from this version on
/// (Linux 6.10).
const LANDLOCK_IOCTL: ABI = ABI::V5;
/// Landlock keeps signals and abstract unix sockets inside from this version
/// on (Linux 6.12).
const LANDLOCK_SCOPE: ABI = ABI::V6;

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

/// What the running system enforces of the sandbox: one field for each thing
/// the sandbox asks for. `sandbox = required` needs them all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    /// Files are read below the web root and written in the log directory
    /// only, and no program is executed (Landlock, Linux 5.13).
    pub files: bool,
    /// Truncating a file counts as writing it (Landlock, Linux 6.2).
    pub truncate: bool,
    /// Device files take no commands (Landlock, Linux 6.10).
    pub device_ioctl: bool,
    /// TCP listens and connects on the ports of the plan only (Landlock,
    /// Linux 6.7).
    pub network: bool,
    /// No signal to a process outside and no connection to an abstract unix
    /// socket outside (Landlock, Linux 6.12).
    pub scopes: bool,
    /// Landlock took every rule it was given, not only a part it knows.
    pub landlock_complete: bool,
    /// The system call filter is installed (seccomp).
    pub syscalls: bool,
    /// No other thread ran when the sandbox was entered, and that was seen,
    /// not assumed.
    pub alone: bool,
}

impl Report {
    pub fn complete(self) -> bool {
        self.missing().is_empty()
    }

    /// The areas that are restricted, for the log. An area with a gap is
    /// named here and its gap in [`Report::missing`].
    pub fn enforced(self) -> Vec<&'static str> {
        let parts = [
            (self.files, "files"),
            (self.network, "network"),
            (self.scopes, "signals"),
            (self.syscalls, "system calls"),
        ];
        let enforced = parts.iter().filter(|(enforced, _)| *enforced);
        enforced.map(|(_, name)| *name).collect()
    }

    /// What is missing, for the log.
    pub fn missing(self) -> Vec<&'static str> {
        let parts = [
            (self.files, "files (Landlock, Linux 5.13)"),
            // Without the file rules these two go without saying
            (
                self.truncate || !self.files,
                "truncating files (Landlock, Linux 6.2)",
            ),
            (
                self.device_ioctl || !self.files,
                "commands to device files (Landlock, Linux 6.10)",
            ),
            (self.network, "network (Landlock, Linux 6.7)"),
            (
                self.scopes,
                "signals and abstract unix sockets (Landlock, Linux 6.12)",
            ),
        ];
        let missing = parts.iter().filter(|(enforced, _)| !enforced);
        let mut missing: Vec<&'static str> = missing.map(|(_, name)| *name).collect();
        // Nothing above explains it: say so rather than call it complete
        if missing.is_empty() && !self.landlock_complete {
            missing.push("a part of the file and network rules (Landlock)");
        }
        if !self.syscalls {
            missing.push("system calls (seccomp)");
        }
        if !self.alone {
            missing.push(
                "threads that ran before the sandbox, if any (/proc/self/task cannot be read \
                 to rule them out)",
            );
        }
        missing
    }
}

/// Enters the sandbox. An error means the process is in an unknown state
/// between "free" and "confined" and must not go on.
pub fn enter(plan: &Plan) -> Result<Report, String> {
    // Landlock confines the calling thread and the ones it starts: a thread
    // that already runs would stay outside
    let alone = alone(thread_count())?;
    let landlock = restrict_files_and_network(plan)?;
    let syscalls = restrict_syscalls()?;
    Ok(Report {
        syscalls,
        alone,
        ..landlock
    })
}

/// How many threads this process has, when the system tells.
fn thread_count() -> Option<usize> {
    let tasks = std::fs::read_dir("/proc/self/task").ok()?;
    Some(tasks.count())
}

/// Whether this thread is known to be the only one. More than one is an
/// error. Not knowing is not: it is reported, and never taken for one.
fn alone(threads: Option<usize>) -> Result<bool, String> {
    match threads {
        Some(1) => Ok(true),
        Some(threads) if threads > 1 => Err(format!(
            "the sandbox must be entered before threads start, {threads} are running"
        )),
        // No /proc, or one that does not show this process
        _ => Ok(false),
    }
}

/// The Landlock fields of the report, from what Landlock said once the rules
/// were in force: how much of them the system took, and the version it
/// speaks (`None` without Landlock). The other fields are left unset.
fn landlock_report(taken: &RulesetStatus, version: Option<ABI>) -> Report {
    let enforced = *taken != RulesetStatus::NotEnforced;
    let since = |needed: ABI| enforced && version.is_some_and(|version| version >= needed);
    Report {
        files: since(ABI::V1),
        truncate: since(LANDLOCK_TRUNCATE),
        device_ioctl: since(LANDLOCK_IOCTL),
        network: since(LANDLOCK_NET),
        scopes: since(LANDLOCK_SCOPE),
        landlock_complete: *taken == RulesetStatus::FullyEnforced,
        syscalls: false,
        alone: false,
    }
}

fn restrict_files_and_network(plan: &Plan) -> Result<Report, String> {
    let read = AccessFs::ReadFile | AccessFs::ReadDir;
    let write = AccessFs::WriteFile | AccessFs::MakeReg | AccessFs::RemoveFile | AccessFs::Truncate;
    let fail = |what: &str, error: &dyn std::fmt::Display| format!("sandbox: {what}: {error}");

    // Whatever the rules below do not allow is denied: every way to use a
    // file (executing one among them) and all TCP listening and connecting.
    // A system that does not know a part of this leaves that part out and
    // says so in the status (the crate's best effort, its default).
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

    let version = match status.landlock {
        LandlockStatus::Available { effective_abi, .. } => Some(effective_abi),
        _ => None,
    };
    Ok(landlock_report(&status.ruleset, version))
}

/// The system calls of a running server, for any arguments. Found by tracing
/// the test suites (`strace -f`), then completed with the variants another C
/// library or kernel version uses for the same thing. What is not here and
/// not given a rule in [`syscall_filter`] fails with `EPERM`: starting
/// programs, tracing, mounting, datagram and raw sockets, and the rest.
///
/// A call belongs here only when no argument of it reaches something a
/// server has no use for. One that does gets a rule for its arguments.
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
    // Threads; clone is allowed below, for threads without new namespaces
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
    // Landlock decides the ports. Sending and socket options are below too.
    libc::SYS_bind,
    libc::SYS_listen,
    libc::SYS_accept4,
    libc::SYS_connect,
    libc::SYS_shutdown,
    libc::SYS_getsockname,
    libc::SYS_getpeername,
    libc::SYS_getsockopt,
    // Fills in the address of the sender, which harms nothing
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

/// The flags of `clone` that give the new task a namespace of its own. In a
/// user namespace a process holds every capability, which opens kernel code
/// no unprivileged process reaches otherwise. `CLONE_NEWTIME` shares its bit
/// with the exit signal and is asked for through `clone3` and `unshare`
/// only; it is listed all the same.
const CLONE_NAMESPACES: libc::c_int = libc::CLONE_NEWNS
    | libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET
    | libc::CLONE_NEWTIME;

/// The protocols of a stream socket: TCP, by default or by name. MPTCP, SCTP
/// and SMC carry streams over the same addresses, and Landlock's port rules
/// are for TCP sockets only.
const SOCKET_PROTOCOLS: &[libc::c_int] = &[0, libc::IPPROTO_TCP];

/// The socket options the server sets, as (level, name): on a listener
/// before it is bound (`net.rs`), and on every connection it accepts or
/// opens to a backend. Every other option fails with `EPERM`: packet filters
/// (`SO_ATTACH_FILTER`), kernel protocols on top of TCP (`TCP_ULP`), another
/// congestion control, connection repair, the device or mark of a socket.
/// A new option in the server needs a line here.
const SOCKET_OPTIONS: &[(libc::c_int, libc::c_int)] = &[
    (libc::SOL_SOCKET, libc::SO_REUSEADDR),
    (libc::IPPROTO_TCP, libc::TCP_NODELAY),
];

/// The `fcntl` commands allowed for any argument: the flags of a descriptor
/// are read (the standard library of a debug build, when it closes a file)
/// and close-on-exec is set (musl, after every `open` and duplicate), the
/// flags of the open file behind it are read (before a listener is made
/// non-blocking), a descriptor is duplicated (the runtime's handles on its
/// event queue). `F_SETFL` has a rule of its own. Not here: `F_SETOWN`,
/// `F_SETOWN_EX` and `F_SETSIG`, which choose a process and a signal the
/// kernel sends for a descriptor, and locks, leases, seals.
const FCNTL_COMMANDS: &[libc::c_int] = &[
    libc::F_GETFD,
    libc::F_SETFD,
    libc::F_GETFL,
    libc::F_DUPFD_CLOEXEC,
];

fn syscall_filter(arch: TargetArch) -> Result<BpfProgram, seccompiler::Error> {
    // An argument the kernel reads as an `int` or as flags in its lower
    // half: the upper half is not looked at, as in the kernel
    let arg = |index: u8, op: SeccompCmpOp, value: u64| {
        SeccompCondition::new(index, SeccompCmpArgLen::Dword, op, value)
    };
    let int = |index: u8, value: libc::c_int| arg(index, SeccompCmpOp::Eq, value as u64);
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for syscall in ALLOWED.iter().chain(ALLOWED_OLD_NAMES) {
        rules.insert(*syscall, Vec::new());
    }

    // No new executable memory. The code of the mods was compiled before.
    let no_exec = arg(2, SeccompCmpOp::MaskedEq(libc::PROT_EXEC as u64), 0)?;
    for syscall in [libc::SYS_mmap, libc::SYS_mprotect] {
        rules.insert(syscall, vec![SeccompRule::new(vec![no_exec.clone()])?]);
    }

    // Threads only: no namespace, and no process of its own, which a server
    // that cannot start a program has no use for. The C library asks for a
    // thread with clone3 first; `clone3_filter` sends it here.
    let thread_only = arg(
        0,
        SeccompCmpOp::MaskedEq((CLONE_NAMESPACES | libc::CLONE_THREAD) as u64),
        libc::CLONE_THREAD as u64,
    )?;
    rules.insert(libc::SYS_clone, vec![SeccompRule::new(vec![thread_only])?]);
    // Allowed by this filter so that the answer of `clone3_filter` stands:
    // of two refusals the kernel would give this filter's `EPERM`, and the
    // C library gives up on that
    rules.insert(libc::SYS_clone3, Vec::new());

    // TCP sockets, and the pair of local sockets the runtime wakes itself
    // with. Nothing that reaches a datagram, raw or netlink socket.
    let stream = arg(1, SeccompCmpOp::MaskedEq(0xF), libc::SOCK_STREAM as u64)?;
    let mut sockets = Vec::new();
    for family in [libc::AF_INET, libc::AF_INET6] {
        for protocol in SOCKET_PROTOCOLS {
            let conditions = vec![int(0, family)?, stream.clone(), int(2, *protocol)?];
            sockets.push(SeccompRule::new(conditions)?);
        }
    }
    rules.insert(libc::SYS_socket, sockets);
    let local = int(0, libc::AF_UNIX)?;
    rules.insert(
        libc::SYS_socketpair,
        vec![SeccompRule::new(vec![local, stream])?],
    );

    // Data goes out on a connection, never to an address: with one, sendto
    // can open a connection itself (TCP Fast Open), and Landlock's port
    // rules are asked on connect only. The address is a pointer, so all of
    // it is compared.
    let no_address = SeccompCondition::new(4, SeccompCmpArgLen::Qword, SeccompCmpOp::Eq, 0)?;
    rules.insert(libc::SYS_sendto, vec![SeccompRule::new(vec![no_address])?]);

    let mut options = Vec::new();
    for (level, name) in SOCKET_OPTIONS {
        options.push(SeccompRule::new(vec![int(1, *level)?, int(2, *name)?])?);
    }
    rules.insert(libc::SYS_setsockopt, options);

    let mut fcntl = Vec::new();
    for command in FCNTL_COMMANDS {
        fcntl.push(SeccompRule::new(vec![int(1, *command)?])?);
    }
    // The flags of an open file (non-blocking), except the one that asks
    // for a signal when the file is ready
    let no_signal = arg(2, SeccompCmpOp::MaskedEq(libc::O_ASYNC as u64), 0)?;
    fcntl.push(SeccompRule::new(vec![int(1, libc::F_SETFL)?, no_signal])?);
    rules.insert(libc::SYS_fcntl, fcntl);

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

/// A second filter, for `clone3` alone. That call takes its flags in a
/// structure in memory, which a filter cannot read, so it cannot be allowed
/// for threads and refused for namespaces. It is answered with "no such
/// system call" instead: the C library then starts the thread with `clone`,
/// whose flags [`syscall_filter`] checks (glibc from 2.34 on tries `clone3`
/// first; musl only ever uses `clone`). A filter has one answer for all it
/// matches, hence two filters; the kernel asks both and takes the stricter
/// answer.
fn clone3_filter(arch: TargetArch) -> Result<BpfProgram, seccompiler::Error> {
    let filter = SeccompFilter::new(
        BTreeMap::from([(libc::SYS_clone3, Vec::new())]),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        arch,
    )?;
    Ok(filter.try_into()?)
}

/// Installs the system call filters. `Ok(false)`: this kind of machine has
/// none.
fn restrict_syscalls() -> Result<bool, String> {
    let Ok(arch) = TargetArch::try_from(std::env::consts::ARCH) else {
        return Ok(false);
    };
    let fail = |error: &dyn std::fmt::Display| format!("sandbox: system call filter: {error}");
    let no_clone3 = clone3_filter(arch).map_err(|e| fail(&e))?;
    let program = syscall_filter(arch).map_err(|e| fail(&e))?;
    // For every thread of the process, not only this one: there should be no
    // other (`alone`), and if one hides it is at least inside this part.
    // The small filter goes first: after the other one no filter can be
    // installed any more.
    match seccompiler::apply_filter_all_threads(&no_clone3) {
        Ok(()) => {}
        // A kernel built without seccomp
        Err(seccompiler::Error::Prctl(error) | seccompiler::Error::Seccomp(error))
            if matches!(error.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) =>
        {
            return Ok(false);
        }
        Err(error) => return Err(fail(&error)),
    }
    seccompiler::apply_filter_all_threads(&program).map_err(|e| fail(&e))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use seccompiler::sock_filter;

    use super::*;

    /// What the kernel does with a system call.
    #[derive(Debug, PartialEq, Eq)]
    enum Answer {
        Allow,
        Errno(i32),
        Other(u32),
    }
    use Answer::{Allow, Errno};
    const REFUSED: Answer = Errno(libc::EPERM);

    /// Both filters, in the order the kernel asks them: the one installed
    /// last comes first. `None` on a machine without filters.
    fn filters() -> Option<[BpfProgram; 2]> {
        let arch = TargetArch::try_from(std::env::consts::ARCH).ok()?;
        let main = syscall_filter(arch).expect("the main filter");
        let clone3 = clone3_filter(arch).expect("the clone3 filter");
        Some([main, clone3])
    }

    /// Runs one filter over one system call, the way the kernel does. It
    /// knows the instructions seccompiler writes and no others.
    fn run(program: &[sock_filter], syscall: i64, args: [u64; 6]) -> u32 {
        // struct seccomp_data in 32-bit words: the number of the call, the
        // architecture, the instruction pointer, six arguments (low half
        // first on the machines that have filters)
        let mut data = [0u32; 16];
        data[0] = syscall as u32;
        // The architecture the filter checks for, taken from that check
        data[1] = program[1].k;
        for (index, value) in args.iter().enumerate() {
            data[4 + 2 * index] = *value as u32;
            data[5 + 2 * index] = (*value >> 32) as u32;
        }
        let (mut at, mut loaded) = (0, 0u32);
        loop {
            let step = &program[at];
            at += 1;
            let jump = |taken: bool| usize::from(if taken { step.jt } else { step.jf });
            match step.code {
                0x20 => loaded = data[step.k as usize / 4], // load a word
                0x54 => loaded &= step.k,
                0x05 => at += step.k as usize, // jump
                0x15 => at += jump(loaded == step.k),
                0x25 => at += jump(loaded > step.k),
                0x35 => at += jump(loaded >= step.k),
                0x06 => return step.k, // the answer
                code => panic!("instruction {code:#x} is not known to this test"),
            }
        }
    }

    /// The answer of all filters together: the strictest one, and of two
    /// equally strict ones the first (`seccomp_run_filters` in the kernel).
    fn answer(filters: &[BpfProgram], syscall: i64, args: &[u64]) -> Answer {
        let mut all = [0; 6];
        all[..args.len()].copy_from_slice(args);
        let action = |result: u32| (result & libc::SECCOMP_RET_ACTION_FULL) as i32;
        let mut strictest = libc::SECCOMP_RET_ALLOW;
        for filter in filters {
            let result = run(filter, syscall, all);
            if action(result) < action(strictest) {
                strictest = result;
            }
        }
        match strictest & libc::SECCOMP_RET_ACTION_FULL {
            libc::SECCOMP_RET_ALLOW => Allow,
            libc::SECCOMP_RET_ERRNO => Errno((strictest & libc::SECCOMP_RET_DATA) as i32),
            _ => Answer::Other(strictest),
        }
    }

    /// An `int` argument as the register holds it.
    fn int(value: libc::c_int) -> u64 {
        value as u32 as u64
    }

    #[test]
    fn the_filters_compile() {
        let Some([main, clone3]) = filters() else {
            return;
        };
        assert!(
            main.len() > ALLOWED.len() && main.len() < 4096,
            "{}",
            main.len()
        );
        assert!(clone3.len() < 16, "{}", clone3.len());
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
            libc::SYS_clone,
            libc::SYS_clone3,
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
            libc::SYS_setsockopt,
            libc::SYS_sendto,
            libc::SYS_sendmsg,
            libc::SYS_sendmmsg,
            libc::SYS_fcntl,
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
    fn calls_without_a_rule_are_allowed_or_refused_whole() {
        let Some(filters) = filters() else {
            return;
        };
        let anything = [u64::MAX; 6];
        for syscall in [libc::SYS_read, libc::SYS_epoll_ctl, libc::SYS_recvfrom] {
            assert_eq!(answer(&filters, syscall, &anything), Allow, "{syscall}");
        }
        for syscall in [
            libc::SYS_execve,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_sendmsg,
            libc::SYS_ioctl,
            libc::SYS_seccomp,
            libc::SYS_kill,
        ] {
            assert_eq!(answer(&filters, syscall, &[]), REFUSED, "{syscall}");
        }
        // A number that is no system call at all
        assert_eq!(answer(&filters, 0x4000_0000 + libc::SYS_read, &[]), REFUSED);
    }

    #[test]
    fn only_tcp_sockets() {
        let Some(filters) = filters() else {
            return;
        };
        let socket = |family, kind, protocol| {
            let args = [int(family), int(kind), int(protocol)];
            answer(&filters, libc::SYS_socket, &args)
        };
        let stream = libc::SOCK_STREAM;
        for family in [libc::AF_INET, libc::AF_INET6] {
            assert_eq!(socket(family, stream, 0), Allow);
            assert_eq!(socket(family, stream, libc::IPPROTO_TCP), Allow);
            let flags = libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
            assert_eq!(socket(family, stream | flags, 0), Allow);
            // Streams that are not TCP: Landlock's port rules pass them by
            const IPPROTO_SMC: libc::c_int = 256;
            for protocol in [libc::IPPROTO_MPTCP, libc::IPPROTO_SCTP, IPPROTO_SMC] {
                assert_eq!(socket(family, stream, protocol), REFUSED, "{protocol}");
            }
            assert_eq!(socket(family, stream, libc::IPPROTO_UDP), REFUSED);
            assert_eq!(socket(family, libc::SOCK_DGRAM, 0), REFUSED);
            assert_eq!(socket(family, libc::SOCK_RAW, libc::IPPROTO_TCP), REFUSED);
            assert_eq!(socket(family, libc::SOCK_SEQPACKET, 0), REFUSED);
        }
        for family in [libc::AF_UNIX, libc::AF_NETLINK, libc::AF_PACKET] {
            assert_eq!(socket(family, stream, 0), REFUSED, "{family}");
        }
    }

    #[test]
    fn nothing_is_sent_to_an_address() {
        let Some(filters) = filters() else {
            return;
        };
        let sendto = |flags: libc::c_int, address: u64, length: u64| {
            let args = [3, 0x7000_0000_1000, 5, int(flags), address, length];
            answer(&filters, libc::SYS_sendto, &args)
        };
        // What `send` of the C library is
        assert_eq!(sendto(libc::MSG_NOSIGNAL, 0, 0), Allow);
        assert_eq!(sendto(0, 0, 0), Allow);
        assert_eq!(sendto(libc::MSG_FASTOPEN, 0x7ffd_1234_5678, 16), REFUSED);
        assert_eq!(sendto(0, 0x7ffd_1234_5678, 16), REFUSED);
        // An address whose lower half is zero is an address
        assert_eq!(sendto(0, 0x7ffd_0000_0000, 16), REFUSED);
        assert_eq!(sendto(0, 1, 0), REFUSED);
    }

    #[test]
    fn threads_but_no_namespaces() {
        let Some(filters) = filters() else {
            return;
        };
        let clone = |flags: libc::c_int| answer(&filters, libc::SYS_clone, &[int(flags)]);
        // What glibc and musl ask a thread with
        let thread = libc::CLONE_VM
            | libc::CLONE_FS
            | libc::CLONE_FILES
            | libc::CLONE_SIGHAND
            | libc::CLONE_THREAD
            | libc::CLONE_SYSVSEM
            | libc::CLONE_SETTLS
            | libc::CLONE_PARENT_SETTID
            | libc::CLONE_CHILD_CLEARTID;
        assert_eq!(clone(thread), Allow);
        assert_eq!(clone(thread | libc::CLONE_DETACHED), Allow);
        // A process of its own (fork) is not a thread
        assert_eq!(clone(libc::SIGCHLD), REFUSED);
        assert_eq!(
            clone(libc::CLONE_VM | libc::CLONE_VFORK | libc::SIGCHLD),
            REFUSED
        );
        for namespace in [
            libc::CLONE_NEWUSER,
            libc::CLONE_NEWNET,
            libc::CLONE_NEWNS,
            libc::CLONE_NEWPID,
            libc::CLONE_NEWIPC,
            libc::CLONE_NEWUTS,
            libc::CLONE_NEWCGROUP,
            libc::CLONE_NEWTIME,
        ] {
            assert_eq!(clone(namespace | libc::SIGCHLD), REFUSED, "{namespace:#x}");
            assert_eq!(clone(namespace | thread), REFUSED, "{namespace:#x}");
        }
        assert_eq!(
            clone(libc::CLONE_NEWUSER | libc::CLONE_NEWNET | libc::CLONE_NEWNS),
            REFUSED
        );
        // The upper half of the register is no flag, to the kernel either
        let upper = int(thread) | 1 << 40;
        assert_eq!(answer(&filters, libc::SYS_clone, &[upper]), Allow);

        // clone3 is "not there", whatever it is asked: the C library falls
        // back to clone on that answer and on no other
        for args in [[0u64; 6], [u64::MAX; 6], [0x7ffd_0000_1000, 88, 0, 0, 0, 0]] {
            assert_eq!(
                answer(&filters, libc::SYS_clone3, &args),
                Errno(libc::ENOSYS)
            );
        }
    }

    #[test]
    fn only_the_socket_options_of_the_server() {
        let Some(filters) = filters() else {
            return;
        };
        let setsockopt = |level, name| {
            let args = [3, int(level), int(name), 0x7ffd_0000_1000, 4];
            answer(&filters, libc::SYS_setsockopt, &args)
        };
        assert_eq!(setsockopt(libc::SOL_SOCKET, libc::SO_REUSEADDR), Allow);
        assert_eq!(setsockopt(libc::IPPROTO_TCP, libc::TCP_NODELAY), Allow);
        for (level, name) in [
            (libc::SOL_SOCKET, libc::SO_ATTACH_FILTER),
            (libc::SOL_SOCKET, libc::SO_ATTACH_BPF),
            (libc::SOL_SOCKET, libc::SO_BINDTODEVICE),
            (libc::SOL_SOCKET, libc::SO_MARK),
            (libc::SOL_SOCKET, libc::SO_KEEPALIVE),
            (libc::IPPROTO_TCP, libc::TCP_ULP),
            (libc::IPPROTO_TCP, libc::TCP_CONGESTION),
            (libc::IPPROTO_TCP, libc::TCP_FASTOPEN_CONNECT),
            (libc::IPPROTO_TCP, libc::TCP_REPAIR),
            (libc::IPPROTO_IP, libc::IP_TRANSPARENT),
            (libc::IPPROTO_IPV6, libc::IPV6_V6ONLY),
            // A name of the list at the level of the other
            (libc::SOL_SOCKET, libc::TCP_NODELAY),
            (libc::IPPROTO_TCP, libc::SO_REUSEADDR),
        ] {
            assert_eq!(setsockopt(level, name), REFUSED, "{level} {name}");
        }
    }

    #[test]
    fn only_the_fcntl_commands_of_the_server() {
        let Some(filters) = filters() else {
            return;
        };
        let fcntl = |command, arg: libc::c_int| {
            answer(&filters, libc::SYS_fcntl, &[3, int(command), int(arg)])
        };
        assert_eq!(fcntl(libc::F_GETFD, 0), Allow);
        assert_eq!(fcntl(libc::F_SETFD, libc::FD_CLOEXEC), Allow);
        assert_eq!(fcntl(libc::F_GETFL, 0), Allow);
        assert_eq!(fcntl(libc::F_DUPFD_CLOEXEC, 3), Allow);
        assert_eq!(fcntl(libc::F_SETFL, libc::O_RDWR | libc::O_NONBLOCK), Allow);
        assert_eq!(fcntl(libc::F_SETFL, libc::O_APPEND), Allow);
        assert_eq!(fcntl(libc::F_SETFL, libc::O_ASYNC), REFUSED);
        assert_eq!(
            fcntl(libc::F_SETFL, libc::O_NONBLOCK | libc::O_ASYNC),
            REFUSED
        );
        // The same numbers on every machine that has filters
        const F_SETSIG: libc::c_int = 10;
        const F_SETOWN_EX: libc::c_int = 15;
        for command in [
            libc::F_SETOWN,
            F_SETSIG,
            F_SETOWN_EX,
            libc::F_DUPFD,
            libc::F_SETLK,
            libc::F_SETLKW,
            libc::F_OFD_SETLK,
            libc::F_SETLEASE,
            libc::F_NOTIFY,
            libc::F_SETPIPE_SZ,
            libc::F_ADD_SEALS,
        ] {
            assert_eq!(fcntl(command, 1), REFUSED, "{command}");
        }
    }

    #[test]
    fn the_older_rules_still_hold() {
        let Some(filters) = filters() else {
            return;
        };
        let prot = |prot: libc::c_int| answer(&filters, libc::SYS_mmap, &[0, 4096, int(prot)]);
        assert_eq!(prot(libc::PROT_READ | libc::PROT_WRITE), Allow);
        assert_eq!(prot(libc::PROT_READ | libc::PROT_EXEC), REFUSED);
        let me = u64::from(std::process::id());
        assert_eq!(answer(&filters, libc::SYS_tgkill, &[me, me, 6]), Allow);
        assert_eq!(answer(&filters, libc::SYS_tgkill, &[1, 1, 9]), REFUSED);
        assert_eq!(answer(&filters, libc::SYS_prctl, &[PR_SET_NAME]), Allow);
        let no_new_privs = int(libc::PR_SET_NO_NEW_PRIVS);
        assert_eq!(answer(&filters, libc::SYS_prctl, &[no_new_privs]), REFUSED);
        let unix = [int(libc::AF_UNIX), int(libc::SOCK_STREAM)];
        assert_eq!(answer(&filters, libc::SYS_socketpair, &unix), Allow);
        let datagrams = [int(libc::AF_UNIX), int(libc::SOCK_DGRAM)];
        assert_eq!(answer(&filters, libc::SYS_socketpair, &datagrams), REFUSED);
    }

    const ALL: Report = Report {
        files: true,
        truncate: true,
        device_ioctl: true,
        network: true,
        scopes: true,
        landlock_complete: true,
        syscalls: true,
        alone: true,
    };

    /// The report of a system whose Landlock speaks `version`, everything
    /// else in place.
    fn on_landlock(taken: &RulesetStatus, version: Option<ABI>) -> Report {
        Report {
            syscalls: true,
            alone: true,
            ..landlock_report(taken, version)
        }
    }

    #[test]
    fn a_report_names_what_is_missing() {
        assert!(ALL.complete() && ALL.missing().is_empty());
        assert_eq!(
            ALL.enforced(),
            ["files", "network", "signals", "system calls"]
        );
        let no_filter = Report {
            syscalls: false,
            ..ALL
        };
        assert!(!no_filter.complete());
        assert_eq!(no_filter.missing(), ["system calls (seccomp)"]);
        assert_eq!(no_filter.enforced(), ["files", "network", "signals"]);
    }

    #[test]
    fn only_a_fully_enforced_landlock_is_complete() {
        let full = RulesetStatus::FullyEnforced;
        let part = RulesetStatus::PartiallyEnforced;
        let none = RulesetStatus::NotEnforced;

        assert_eq!(on_landlock(&full, Some(ABI::V6)), ALL);
        // A newer kernel than these rules were written for
        assert_eq!(on_landlock(&full, Some(ABI::V7)), ALL);

        // Linux 6.7 to 6.11: files and ports, no scopes
        let linux_6_7 = on_landlock(&part, Some(ABI::V4));
        assert!(linux_6_7.files && linux_6_7.network && !linux_6_7.scopes);
        assert!(!linux_6_7.complete());
        assert_eq!(
            linux_6_7.missing(),
            [
                "commands to device files (Landlock, Linux 6.10)",
                "signals and abstract unix sockets (Landlock, Linux 6.12)",
            ]
        );
        assert_eq!(linux_6_7.enforced(), ["files", "network", "system calls"]);
        assert_eq!(
            on_landlock(&part, Some(ABI::V5)).missing(),
            ["signals and abstract unix sockets (Landlock, Linux 6.12)"]
        );

        // Linux 5.13: files only, and not every right
        let linux_5_13 = on_landlock(&part, Some(ABI::V1));
        assert!(linux_5_13.files && !linux_5_13.network && !linux_5_13.complete());
        assert_eq!(
            linux_5_13.missing(),
            [
                "truncating files (Landlock, Linux 6.2)",
                "commands to device files (Landlock, Linux 6.10)",
                "network (Landlock, Linux 6.7)",
                "signals and abstract unix sockets (Landlock, Linux 6.12)",
            ]
        );
        assert_eq!(linux_5_13.enforced(), ["files", "system calls"]);

        // No Landlock, or switched off: nothing of it, whatever version
        for version in [None, Some(ABI::V6)] {
            let without = on_landlock(&none, version);
            assert!(!without.files && !without.network && !without.scopes);
            assert_eq!(
                without.missing(),
                [
                    "files (Landlock, Linux 5.13)",
                    "network (Landlock, Linux 6.7)",
                    "signals and abstract unix sockets (Landlock, Linux 6.12)",
                ]
            );
            assert_eq!(without.enforced(), ["system calls"]);
        }

        // "Partially" is never complete, even when no part can be named
        let unexplained = on_landlock(&part, Some(ABI::V6));
        assert!(!unexplained.complete());
        assert_eq!(
            unexplained.missing(),
            ["a part of the file and network rules (Landlock)"]
        );
    }

    #[test]
    fn not_knowing_the_threads_is_not_being_alone() {
        assert_eq!(alone(Some(1)), Ok(true));
        assert!(alone(Some(2)).is_err());
        assert!(alone(Some(40)).is_err());
        // /proc cannot be read, or shows nothing of this process
        assert_eq!(alone(None), Ok(false));
        assert_eq!(alone(Some(0)), Ok(false));

        let unknown = Report {
            alone: false,
            ..ALL
        };
        assert!(!unknown.complete());
        assert_eq!(unknown.missing().len(), 1);
        assert!(unknown.missing()[0].starts_with("threads that ran before the sandbox"));
        // A test runs beside other threads, and this is how that is seen
        assert!(thread_count().is_some_and(|threads| threads >= 1));
    }
}
