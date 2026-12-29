use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use carbon::config;
use carbon::http::Kernel;
use carbon::logging::{self, Category};
use carbon::mods::host::ModHost;
use carbon::rate_limit::RateLimiter;
use carbon::route::RouteTable;
use carbon::services::proxy::Proxy;
use carbon::services::static_files::StaticFiles;
use carbon::{log_error, log_info, net};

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
    let code = run(config);
    logging::shutdown();
    code
}

fn run(config: config::Config) -> ExitCode {
    let static_files = match StaticFiles::new(&config.www_path) {
        Ok(static_files) => static_files,
        Err(err) => {
            log_error!(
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
                log_error!(Category::Ssl, "{message}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    runtime.enable_all();
    if config.max_threads > 0 {
        runtime.worker_threads(config.max_threads);
    }
    let runtime = match runtime.build() {
        Ok(runtime) => runtime,
        Err(err) => {
            log_error!(Category::General, "Cannot start the runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let proxy = match Proxy::new(&config) {
        Ok(proxy) => proxy,
        Err(message) => {
            log_error!(Category::Network, "{message}");
            return ExitCode::FAILURE;
        }
    };
    // Starts one instance of every mod; a mod that cannot run stops the start
    let mods = match runtime.block_on(ModHost::new(&config)) {
        Ok(mods) => mods,
        Err(message) => {
            log_error!(Category::Mod, "{message}");
            return ExitCode::FAILURE;
        }
    };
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
            log_error!(Category::Network, "{err}");
            ExitCode::FAILURE
        }
    }
}
