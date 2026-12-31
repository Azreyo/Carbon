use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use carbon::config::{self, LogMode, Sandbox};
use carbon::http::Kernel;
use carbon::logging::{self, Category};
use carbon::mods::host::ModHost;
use carbon::rate_limit::RateLimiter;
use carbon::route::RouteTable;
use carbon::services::proxy::Proxy;
use carbon::services::static_files::StaticFiles;
use carbon::{log_error, log_info, log_warn, net, sandbox};

/// Logs why the server cannot start. With `log_mode = off` the log is
/// silent, and a server that gives up must still say why.
macro_rules! fatal {
    ($quiet:expr, $category:expr, $($message:tt)*) => {{
        log_error!($category, $($message)*);
        if $quiet {
            eprintln!($($message)*);
        }
    }};
}

fn main() -> ExitCode {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "server.conf".to_owned());
    let config = match config::load(Path::new(&path)) {
        Ok(config) => config,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = logging::init(config.log_mode, &config.log_file) {
        // The console still gets every line
        eprintln!("Cannot open log file {}: {err}", config.log_file);
    }
    let code = run(config, Path::new(&path));
    logging::shutdown();
    code
}

fn run(config: config::Config, config_path: &Path) -> ExitCode {
    let quiet = config.log_mode == LogMode::Off;
    let static_files = match StaticFiles::new(&config.www_path) {
        Ok(static_files) => static_files,
        Err(err) => {
            fatal!(
                quiet,
                Category::General,
                "www_path '{}' is not accessible: {err}",
                config.www_path
            );
            return ExitCode::FAILURE;
        }
    };
    log_info!(
        Category::General,
        "Serving files from {}",
        static_files.root().display()
    );
    if let Some(message) = config::exposed_file(&config, config_path, static_files.root()) {
        fatal!(quiet, Category::Security, "{message}");
        return ExitCode::FAILURE;
    }

    let rate_limiter = RateLimiter::with_max_connections(config.max_connections);
    log_info!(
        Category::General,
        "Dynamic rate limit set to {} requests per IP per minute",
        rate_limiter.limit()
    );

    let tls = if config.use_https {
        match net::tls_acceptor(&config) {
            Ok(acceptor) => Some(acceptor),
            Err(message) => {
                fatal!(quiet, Category::Ssl, "{message}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    let proxy = match Proxy::new(&config) {
        Ok(proxy) => proxy,
        Err(message) => {
            fatal!(quiet, Category::Network, "{message}");
            return ExitCode::FAILURE;
        }
    };
    // Compiles the mods; none of their code runs yet
    let mods = match ModHost::load(&config) {
        Ok(mods) => mods,
        Err(message) => {
            fatal!(quiet, Category::Mod, "{message}");
            return ExitCode::FAILURE;
        }
    };
    // Asked now: inside the sandbox the answer would ignore a container's limit
    let cpus = std::thread::available_parallelism().map_or(1, usize::from);

    warn_about_root();
    raise_descriptor_limit(config.max_connections);
    // Everything that needs the whole operating system is done. From here
    // on, and before the first thread, the first listener and the first
    // instruction of a mod, the kernel keeps only what serving needs.
    if let Err(message) = enter_sandbox(&config, static_files.root()) {
        fatal!(quiet, Category::Security, "{message}");
        return ExitCode::FAILURE;
    }
    if !config.trusted_proxies.is_empty() {
        let proxies: Vec<String> = config
            .trusted_proxies
            .iter()
            .map(ToString::to_string)
            .collect();
        log_info!(
            Category::Security,
            "The client address is read from X-Forwarded-For on connections from: {}",
            proxies.join(", ")
        );
    }

    let workers = match config.max_threads {
        0 => cpus,
        threads => threads,
    };
    let file_threads = (workers * 4).clamp(MIN_FILE_THREADS, MAX_FILE_THREADS);
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    runtime.enable_all();
    runtime.worker_threads(workers);
    // The threads that read files and compress are a fixed set, see below
    runtime.max_blocking_threads(file_threads);
    runtime.thread_keep_alive(Duration::from_secs(365 * 24 * 3600));
    let runtime = match runtime.build() {
        Ok(runtime) => runtime,
        Err(err) => {
            fatal!(quiet, Category::General, "Cannot start the runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    let started = start_file_threads(&runtime, file_threads);
    if started == 0 {
        fatal!(
            quiet,
            Category::General,
            "Cannot start a thread for reading files: is there a limit on the number of processes?"
        );
        return ExitCode::FAILURE;
    }
    if started < file_threads {
        log_warn!(
            Category::General,
            "Only {started} of {file_threads} threads for reading files could be started"
        );
    }
    // Starts one instance of every mod; a mod that cannot run stops the start
    if let Err(message) = runtime.block_on(mods.start()) {
        fatal!(quiet, Category::Mod, "{message}");
        return ExitCode::FAILURE;
    }
    {
        // The health checks of backend groups are tasks
        let _runtime = runtime.enter();
        proxy.start();
    }
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let kernel = Arc::new(Kernel {
        routes: RouteTable::new(&config),
        static_files,
        rate_limiter,
        proxy,
        mods,
        stopping,
        config,
    });
    match runtime.block_on(net::run(kernel, tls, stop)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            fatal!(quiet, Category::Network, "{err}");
            ExitCode::FAILURE
        }
    }
}

/// The sandbox holds for root too, but what it leaves open (the web root,
/// the log directory, the configured ports) root uses with the rights of
/// root. The server never gives those up, so it says when it has them.
fn warn_about_root() {
    if rustix::process::geteuid().is_root() {
        log_warn!(
            Category::Security,
            "Running as root: the server keeps the rights of root while it serves. Start it \
             as a user of its own; a port below 1024 needs only CAP_NET_BIND_SERVICE"
        );
    }
}

/// File descriptors one connection can need: its socket, and the file it
/// is sent or the connection to its backend.
const DESCRIPTORS_PER_CONNECTION: u64 = 2;
/// Descriptors that belong to no connection: listeners, the log file, the
/// web root, the runtime's own.
const OTHER_DESCRIPTORS: u64 = 64;

/// Makes room for `max_connections`. A shell starts a program with a limit
/// of 1024 open files as a rule, less than the default `max_connections`
/// needs; at the limit new connections fail in `accept` and files cannot be
/// opened, long before `max_connections` is reached. The limit the process
/// may give itself (the hard limit) is not touched.
fn raise_descriptor_limit(max_connections: usize) {
    use rustix::process::{Resource, getrlimit, setrlimit};

    let needed = u64::try_from(max_connections)
        .unwrap_or(u64::MAX)
        .saturating_mul(DESCRIPTORS_PER_CONNECTION)
        .saturating_add(OTHER_DESCRIPTORS);
    let mut limit = getrlimit(Resource::Nofile);
    // `None` is "no limit"
    let Some(current) = limit.current.filter(|current| *current < needed) else {
        return;
    };
    let reachable = limit.maximum.map_or(needed, |most| needed.min(most));
    if reachable > current {
        limit.current = Some(reachable);
        if setrlimit(Resource::Nofile, limit).is_ok() && reachable >= needed {
            return;
        }
    }
    let now = getrlimit(Resource::Nofile).current.unwrap_or(u64::MAX);
    if now < needed {
        log_warn!(
            Category::General,
            "max_connections = {max_connections} can need {needed} open files, the limit of this \
             process is {now}: connections beyond it will fail. Raise the limit (ulimit -n, \
             LimitNOFILE) or lower max_connections"
        );
    }
}

/// Confines the process to what the configuration needs (`sandbox.rs`).
/// Fewest and most threads that read files from disk and compress them.
const MIN_FILE_THREADS: usize = 8;
const MAX_FILE_THREADS: usize = 64;

/// Starts all threads that read files, and returns how many there are now.
///
/// tokio starts such a thread when work arrives and lets it go when it is
/// idle. If none is left and the system refuses a new one (the process limit
/// of a container), tokio panics, which ends the server: a request for a
/// file would do it. With every thread started here and kept, no request
/// depends on starting one.
fn start_file_threads(runtime: &tokio::runtime::Runtime, count: usize) -> usize {
    let started = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(AtomicBool::new(false));
    for _ in 0..count {
        let (started, release) = (Arc::clone(&started), Arc::clone(&release));
        // Each holds its thread until all are there, so that each gets its own
        let hold = move || {
            started.fetch_add(1, Ordering::SeqCst);
            while !release.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        // Without a single thread tokio panics here: the server does not start
        runtime.spawn_blocking(hold);
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while started.load(Ordering::SeqCst) < count && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    release.store(true, Ordering::SeqCst);
    started.load(Ordering::SeqCst)
}

fn enter_sandbox(config: &config::Config, web_root: &Path) -> Result<(), String> {
    if config.sandbox == Sandbox::Off {
        log_warn!(
            Category::Security,
            "Sandbox off: the server process is not confined"
        );
        return Ok(());
    }
    let mut plan = sandbox::Plan {
        read: vec![web_root.to_owned()],
        write: log_dir(config),
        listen: vec![config.port],
        connect: config
            .proxy_routes
            .iter()
            .flat_map(|route| match route.upstream {
                Some(index) => config.upstreams[index]
                    .servers
                    .iter()
                    .map(|server| server.1)
                    .collect(),
                None => vec![route.port],
            })
            .collect(),
    };
    if config.use_https {
        plan.listen.push(config.https_port);
    }
    if let Some(dir) = &plan.write
        && web_root.starts_with(dir)
    {
        log_warn!(
            Category::Security,
            "The log directory {} contains the web root, so the sandbox cannot keep the \
             server from writing there: give log_file a directory of its own",
            dir.display()
        );
    }
    let report = sandbox::enter(&plan)?;
    // Complete means all of it: every rule in force, on every thread
    if report.complete() {
        log_info!(
            Category::Security,
            "Sandbox on: files, network and system calls are restricted"
        );
        return Ok(());
    }
    let missing = report.missing().join(", ");
    if config.sandbox == Sandbox::Required {
        return Err(format!(
            "sandbox = required, but this system cannot restrict: {missing}"
        ));
    }
    let enforced = match report.enforced() {
        enforced if enforced.is_empty() => "nothing".to_owned(),
        enforced => enforced.join(", "),
    };
    log_warn!(
        Category::Security,
        "Sandbox incomplete, this system cannot restrict: {missing}. Restricted: {enforced}"
    );
    Ok(())
}

/// The directory the log file is written and rotated in, if there is one.
fn log_dir(config: &config::Config) -> Option<PathBuf> {
    if config.log_file.is_empty() || config.log_mode == LogMode::Off {
        return None;
    }
    let dir = match Path::new(&config.log_file).parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    // No directory, no log file: logging went to the console only
    std::fs::canonicalize(dir).ok()
}
