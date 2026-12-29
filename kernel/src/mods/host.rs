//! Runs mods: compiles each `.wasm` once, keeps a few instances of it and
//! hands requests to them under the kernel's limits.
//!
//! What a mod cannot do, whatever its code says:
//! * use more memory than `mod_memory_limit` (every growth is approved by the kernel);
//! * hold a worker: it is paused every clock tick so other requests run, and
//!   stopped for good after `mod_cpu_ms`;
//! * fill the kernel's memory: request bodies waiting for it and response
//!   bodies waiting for their clients count against `mod_buffer_limit`, and
//!   a module shaped to make every instance large is not loaded;
//! * take the server down: a trap, a timeout or a broken answer costs one
//!   instance, which is thrown away, and a mod that keeps failing is switched off;
//! * take every request slot: it only has its own `mod_instances`.

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::thread;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use wasmtime::{Engine, ExternType, Linker, Module, Store, Trap, TypedFunc, UpdateDeadline};

use super::api::{self, Caps, ModRequest, ModState, ResponseDraft};
use super::buffers::{Buffers, Held};
use super::mem::{self, PAGE};
use super::supervisor::Breaker;
use super::watch::{LeakReport, Sample, WatchConfig, Watcher};
use crate::config::{Config, LeakAction, ModConfig, ModLimits};
use crate::http::{
    Body, Conn, Kernel, RequestInfo, add_connection_headers, add_security_headers, empty,
    status_response,
};
use crate::logging::Category;
use crate::{log_debug, log_error, log_info, log_warn};

/// Length of a clock tick: how often a running mod is paused, and the unit
/// its CPU budget is counted in.
const TICK: Duration = Duration::from_millis(1);
/// Starting an instance may use this many times the CPU of a request.
const START_BUDGET: u32 = 10;
/// Largest `.wasm` file the kernel compiles.
const MAX_MODULE_BYTES: u64 = 64 << 20;
/// How long a request waits for a free instance before it gets a 503.
const QUEUE_WAIT: Duration = Duration::from_millis(500);
/// How long a client may take to send a request body.
const BODY_TIMEOUT: Duration = Duration::from_secs(30);
/// First reservation for a request body of unknown length.
const BODY_STEP: usize = 64 * 1024;
/// Size of the pieces a mod's response body is handed to the connection in.
const RESPONSE_PIECE: usize = 64 * 1024;

// What makes an instance large outside its linear memory, and so outside
// `mod_memory_limit`. Far above what real mods have.
const MAX_IMPORTS: usize = 256;
const MAX_FUNCTIONS: u64 = 100_000;
const MAX_GLOBALS: u64 = 1024;
const MAX_SEGMENTS: u64 = 100_000;
/// Instances of all mods together. Each reserves 4 GiB of address space (not
/// of memory) and a handful of mappings.
const MAX_INSTANCES: usize = 4096;

/// Advances Wasmtime's epoch once per tick, but only while a mod is running,
/// so an idle server does not wake up a thousand times a second.
struct Clock {
    shared: Arc<ClockShared>,
    thread: thread::Thread,
}

struct ClockShared {
    running: AtomicUsize,
    stopped: AtomicBool,
}

impl Clock {
    fn start(engine: Engine) -> std::io::Result<Clock> {
        let shared = Arc::new(ClockShared {
            running: AtomicUsize::new(0),
            stopped: AtomicBool::new(false),
        });
        let ticker = Arc::clone(&shared);
        let handle = thread::Builder::new()
            .name("carbon-mod-clock".into())
            .spawn(move || {
                while !ticker.stopped.load(Ordering::Relaxed) {
                    if ticker.running.load(Ordering::SeqCst) == 0 {
                        thread::park();
                    } else {
                        thread::sleep(TICK);
                        engine.increment_epoch();
                    }
                }
            })?;
        Ok(Clock {
            shared,
            thread: handle.thread().clone(),
        })
    }

    /// Keeps the clock ticking until the returned guard is dropped.
    fn run(&self) -> Running<'_> {
        if self.shared.running.fetch_add(1, Ordering::SeqCst) == 0 {
            self.thread.unpark();
        }
        Running(self)
    }
}

impl Drop for Clock {
    fn drop(&mut self) {
        self.shared.stopped.store(true, Ordering::Relaxed);
        self.thread.unpark();
    }
}

struct Running<'a>(&'a Clock);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.shared.running.fetch_sub(1, Ordering::SeqCst);
    }
}

/// One running copy of a mod with its own memory.
struct Instance {
    store: Store<ModState>,
    on_request: TypedFunc<(), i32>,
    watcher: Watcher,
    served: u64,
}

/// How a call into a mod ended.
enum Outcome {
    /// The mod built the response.
    Done(ResponseDraft, Option<Held>),
    /// The mod passes: the kernel serves the path as a static file.
    Decline(ResponseDraft),
    /// The mod failed; the kernel answers with this status.
    Failed(StatusCode),
    /// The mod's answer does not fit in its buffer budget right now.
    Busy,
}

struct Mod {
    name: Arc<str>,
    module: Module,
    linker: Linker<ModState>,
    limits: ModLimits,
    watch: WatchConfig,
    /// One permit per instance that may exist.
    slots: Arc<Semaphore>,
    idle: Mutex<Vec<Instance>>,
    breaker: Mutex<Breaker>,
    clock: Arc<Clock>,
    /// `mod_buffer_limit`: kernel memory holding this mod's request and
    /// response bodies.
    buffers: Arc<Buffers>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Nothing is left half-done under these locks, so a poisoned one is usable
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The reason of a failed call, without Wasmtime's backtrace.
fn reason(error: &wasmtime::Error) -> String {
    match error.downcast_ref::<Trap>() {
        Some(trap) => trap.to_string(),
        None => {
            let text = format!("{error:#}");
            text.lines().next().unwrap_or("unknown error").to_owned()
        }
    }
}

impl Mod {
    /// Reads, checks and compiles a mod. Nothing of the mod runs here.
    fn load(engine: &Engine, config: &ModConfig, clock: Arc<Clock>) -> Result<Mod, String> {
        let size = std::fs::metadata(&config.path)
            .map_err(|e| e.to_string())?
            .len();
        if size > MAX_MODULE_BYTES {
            return Err(format!(
                "the file has {size} bytes, the limit is {MAX_MODULE_BYTES}"
            ));
        }
        let bytes = std::fs::read(&config.path).map_err(|e| e.to_string())?;
        // Only WebAssembly binaries are loaded. Precompiled code would be
        // native code the kernel has no way to check.
        if !bytes.starts_with(b"\0asm") {
            return Err("not a WebAssembly binary (.wasm)".into());
        }
        check_shape(&bytes)?;
        let module = Module::from_binary(engine, &bytes).map_err(|e| reason(&e))?;

        check_imports(&module, &config.name, config.caps)?;
        check_exports(&module)?;
        let mut linker = Linker::new(engine);
        api::link(&mut linker, config.caps).map_err(|e| reason(&e))?;
        // Catches an import whose signature differs from the ABI
        linker.instantiate_pre(&module).map_err(|e| reason(&e))?;

        let instances = match config.limits.instances {
            0 => thread::available_parallelism()
                .map_or(1, usize::from)
                .min(64),
            count => count as usize,
        };
        Ok(Mod {
            name: config.name.as_str().into(),
            module,
            linker,
            limits: config.limits.clone(),
            watch: WatchConfig::for_quota(config.limits.memory_limit),
            slots: Arc::new(Semaphore::new(instances)),
            idle: Mutex::new(Vec::with_capacity(instances)),
            breaker: Mutex::new(Breaker::default()),
            clock,
            buffers: Buffers::new(
                usize::try_from(config.limits.buffer_limit).unwrap_or(usize::MAX),
                usize::try_from(config.limits.max_body.max(config.limits.max_response))
                    .unwrap_or(usize::MAX),
            ),
        })
    }

    /// Starts a fresh instance: instantiates the module, checks the ABI
    /// version and runs `carbon_init`. The mod's code runs under its limits.
    async fn start(&self) -> Result<Instance, String> {
        let quota = usize::try_from(self.limits.memory_limit).unwrap_or(usize::MAX);
        let max_response = usize::try_from(self.limits.max_response).unwrap_or(usize::MAX);
        let mut state = ModState::new(Arc::clone(&self.name), quota, max_response);
        state.cpu.start(self.cpu_budget() * START_BUDGET);
        let mut store = Store::new(self.module.engine(), state);
        store.limiter(|state| &mut state.limits);
        store.epoch_deadline_callback(|mut context| {
            let cpu = &mut context.data_mut().cpu;
            if !cpu.charge() {
                return Ok(UpdateDeadline::Interrupt);
            }
            // Let other requests run, then go on until the next tick. The
            // time spent waiting for its turn is not charged to the mod.
            let resumer = cpu.resumer();
            Ok(UpdateDeadline::YieldCustom(
                1,
                Box::pin(async move {
                    tokio::task::yield_now().await;
                    resumer.resume();
                }),
            ))
        });
        store.set_epoch_deadline(1);

        let _running = self.clock.run();
        let instance = self
            .linker
            .instantiate_async(&mut store, &self.module)
            .await
            .map_err(|e| format!("cannot start: {}", reason(&e)))?;
        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or("exports no memory")?;
        store.data_mut().settle(memory);

        let version = instance
            .get_typed_func::<(), i32>(&mut store, "carbon_abi_version")
            .map_err(|e| reason(&e))?
            .call_async(&mut store, ())
            .await
            .map_err(|e| format!("carbon_abi_version failed: {}", reason(&e)))?;
        if version != api::ABI_VERSION {
            return Err(format!(
                "was built for mod ABI version {version}, this kernel has version {}",
                api::ABI_VERSION
            ));
        }
        if let Ok(init) = instance.get_typed_func::<(), i32>(&mut store, "carbon_init") {
            match init.call_async(&mut store, ()).await {
                Ok(0) => {}
                Ok(code) => return Err(format!("carbon_init returned {code}")),
                Err(error) => return Err(format!("carbon_init failed: {}", reason(&error))),
            }
        }
        let on_request = instance
            .get_typed_func::<(), i32>(&mut store, "carbon_on_request")
            .map_err(|e| reason(&e))?;
        // Nothing a mod allocated per request or wrote as a response while
        // starting is kept
        drop(store.data_mut().end());
        Ok(Instance {
            store,
            on_request,
            watcher: Watcher::new(self.watch, Instant::now()),
            served: 0,
        })
    }

    fn cpu_budget(&self) -> Duration {
        Duration::from_millis(self.limits.cpu_ms.into())
    }

    fn failed(&self) {
        if let Some(pause) = lock(&self.breaker).failure(Instant::now()) {
            log_error!(
                Category::Mod,
                "[{}] keeps failing: switched off for {} s",
                self.name,
                pause.as_secs()
            );
        }
    }

    /// Runs one request in an instance. Owns the slot until it is done, so it
    /// finishes and puts the instance back even if the client has gone away.
    async fn run(
        self: Arc<Self>,
        slot: OwnedSemaphorePermit,
        request: ModRequest,
        client: IpAddr,
    ) -> Outcome {
        let idle = lock(&self.idle).pop();
        let mut instance = match idle {
            Some(instance) => instance,
            None => match self.start().await {
                Ok(instance) => instance,
                Err(error) => {
                    log_error!(Category::Mod, "[{}] {}", self.name, error);
                    self.failed();
                    return Outcome::Failed(StatusCode::INTERNAL_SERVER_ERROR);
                }
            },
        };

        let refused = instance.store.data().memory_refusals();
        instance.store.data_mut().begin(request, self.cpu_budget());
        instance.store.set_epoch_deadline(1);
        let result = {
            let _running = self.clock.run();
            instance
                .on_request
                .call_async(&mut instance.store, ())
                .await
        };
        let mut draft = instance.store.data_mut().end();

        let outcome = match result {
            Ok(code @ (api::DONE | api::DECLINE)) => {
                if self.keep(&mut instance, refused) {
                    lock(&self.idle).push(instance);
                }
                if code == api::DECLINE || draft.file.is_some() {
                    // The kernel sends a file: a body the mod wrote is not used
                    draft.body = Vec::new();
                }
                // From here on the body waits for its client outside the
                // instance, so it has to fit in the mod's buffer budget
                match self.buffers.hold(client, draft.body.len()) {
                    Ok(_) if code == api::DECLINE => Outcome::Decline(draft),
                    Ok(held) => Outcome::Done(draft, held),
                    Err(_) => {
                        log_warn!(
                            Category::Mod,
                            "[{}] mod_buffer_limit reached: a response of {} bytes was dropped",
                            self.name,
                            draft.body.len()
                        );
                        Outcome::Busy
                    }
                }
            }
            Ok(other) => {
                // A mod that does not keep to the ABI is as broken as one that crashes
                drop(instance);
                self.failed();
                log_error!(
                    Category::Mod,
                    "[{}] carbon_on_request returned {}, which means nothing",
                    self.name,
                    other
                );
                Outcome::Failed(StatusCode::INTERNAL_SERVER_ERROR)
            }
            Err(error) => {
                // Whatever state the instance is in, nobody will see it again
                drop(instance);
                self.failed();
                if matches!(error.downcast_ref::<Trap>(), Some(Trap::Interrupt)) {
                    log_error!(
                        Category::Mod,
                        "[{}] stopped: a request used more than mod_cpu_ms = {}",
                        self.name,
                        self.limits.cpu_ms
                    );
                    Outcome::Failed(StatusCode::GATEWAY_TIMEOUT)
                } else {
                    log_error!(Category::Mod, "[{}] crashed: {}", self.name, reason(&error));
                    Outcome::Failed(StatusCode::INTERNAL_SERVER_ERROR)
                }
            }
        };
        drop(slot);
        outcome
    }

    /// Looks at an instance after a request and says whether it stays.
    fn keep(&self, instance: &mut Instance, refused_before: u64) -> bool {
        instance.served += 1;
        let state = instance.store.data();
        if state.memory_refusals() > refused_before {
            // Not a failure of the mod: it answered, and a client that sends
            // large requests must not be able to switch it off for everyone
            log_warn!(
                Category::Mod,
                "[{}] reached mod_memory_limit = {} KiB; the instance is replaced",
                self.name,
                self.limits.memory_limit / 1024
            );
            lock(&self.breaker).success(Instant::now());
            return false;
        }
        lock(&self.breaker).success(Instant::now());

        let stats = state.heap.stats();
        let sample = Sample {
            bytes: stats.live_bytes + state.limits.untracked,
            live: stats.live,
        };
        if let Some(report) = instance.watcher.sample(sample, Instant::now()) {
            let recycle = self.limits.leak_action == LeakAction::Recycle;
            log_warn!(
                Category::Mod,
                "[{}] LEAK_SUSPECT: {}; {}",
                self.name,
                describe_leak(&report, instance.store.data()),
                if recycle {
                    "the instance is replaced"
                } else {
                    "nothing is done (mod_leak_action = warn)"
                }
            );
            if recycle {
                return false;
            }
        }
        if self.limits.max_requests > 0 && instance.served >= self.limits.max_requests {
            log_debug!(
                Category::Mod,
                "[{}] instance replaced after {} requests",
                self.name,
                instance.served
            );
            return false;
        }
        true
    }
}

fn describe_leak(report: &LeakReport, state: &ModState) -> String {
    let mut text = format!(
        "memory left after each request rose by {} bytes over {} requests",
        report.rise, report.requests
    );
    match report.top {
        Some((slot, blocks)) => {
            let size = match mem::slot_size(slot) {
                Some(size) => format!("{size} bytes"),
                None => "more than 64 KiB".to_owned(),
            };
            let per_request = blocks as f64 / report.requests.max(1) as f64;
            text.push_str(&format!(
                ": +{blocks} blocks of {size} never freed ({per_request:.2} per request)"
            ));
            if let Some(born) = state.heap.oldest(slot) {
                text.push_str(&format!(
                    ", the oldest from request {born} of {}",
                    state.seq
                ));
            }
        }
        None => text.push_str(&format!(
            ": in memory the mod grew itself, now {} pages",
            state.limits.untracked / PAGE as u64
        )),
    }
    text
}

/// Refuses a module built to make each instance large in ways that
/// `mod_memory_limit` does not see: globals, function references and segment
/// state live in the instance, outside the mod's linear memory.
fn check_shape(bytes: &[u8]) -> Result<(), String> {
    use wasmparser::{Parser, Payload};

    let (mut functions, mut globals, mut segments) = (0u64, 0u64, 0u64);
    for payload in Parser::new(0).parse_all(bytes) {
        match payload.map_err(|error| error.message().to_owned())? {
            Payload::FunctionSection(section) => functions += u64::from(section.count()),
            Payload::GlobalSection(section) => globals += u64::from(section.count()),
            Payload::ElementSection(section) => segments += u64::from(section.count()),
            Payload::DataSection(section) => segments += u64::from(section.count()),
            _ => {}
        }
    }
    for (what, count, limit) in [
        ("functions", functions, MAX_FUNCTIONS),
        ("globals", globals, MAX_GLOBALS),
        ("data and element segments", segments, MAX_SEGMENTS),
    ] {
        if count > limit {
            return Err(format!("has {count} {what}, the limit is {limit}"));
        }
    }
    Ok(())
}

/// Every import must be a kernel function the mod has been granted.
fn check_imports(module: &Module, name: &str, caps: Caps) -> Result<(), String> {
    let count = module.imports().len();
    if count > MAX_IMPORTS {
        return Err(format!("has {count} imports, the limit is {MAX_IMPORTS}"));
    }
    for import in module.imports() {
        if import.module() != api::IMPORT_MODULE {
            return Err(format!(
                "imports {}::{}; a mod can only import from {}",
                import.module(),
                import.name(),
                api::IMPORT_MODULE
            ));
        }
        let needs = match import.name() {
            "log" if !caps.log => "log",
            "resp_file" if !caps.static_files => "static",
            _ => continue,
        };
        return Err(format!(
            "imports {}::{} without permission; grant it with \"mod_allow = {name} {needs}\"",
            api::IMPORT_MODULE,
            import.name()
        ));
    }
    Ok(())
}

fn check_exports(module: &Module) -> Result<(), String> {
    match module.get_export("memory") {
        Some(ExternType::Memory(_)) => {}
        _ => return Err("does not export its memory as \"memory\"".into()),
    }
    for function in ["carbon_abi_version", "carbon_on_request"] {
        match module.get_export(function) {
            Some(ExternType::Func(_)) => {}
            _ => return Err(format!("does not export the function {function}")),
        }
    }
    Ok(())
}

/// All mods of the server.
pub struct ModHost {
    mods: Vec<Arc<Mod>>,
}

impl ModHost {
    /// Loads every configured mod and starts one instance of each, so a mod
    /// that cannot run is found at startup and not by the first visitor.
    pub async fn new(config: &Config) -> Result<ModHost, String> {
        if config.mods.is_empty() {
            return Ok(ModHost { mods: Vec::new() });
        }
        let mut engine_config = wasmtime::Config::new();
        engine_config.epoch_interruption(true);
        // The WebAssembly features a mod may use are named here, so that a
        // newer Wasmtime cannot widen them unnoticed. Threads, GC types and
        // exceptions are not compiled into the kernel at all.
        engine_config.wasm_multi_memory(false);
        engine_config.wasm_memory64(false);
        engine_config.wasm_tail_call(false);
        engine_config.wasm_relaxed_simd(false);
        engine_config.wasm_wide_arithmetic(false);
        engine_config.wasm_custom_page_sizes(false);
        engine_config.wasm_extended_const(false);
        engine_config.wasm_stack_switching(false);
        let engine = Engine::new(&engine_config).map_err(|e| reason(&e))?;
        let clock = Arc::new(Clock::start(engine.clone()).map_err(|e| e.to_string())?);

        let mut mods = Vec::with_capacity(config.mods.len());
        for mod_config in &config.mods {
            let fail =
                |error: String| format!("mod '{}' ({}): {error}", mod_config.name, mod_config.path);
            let module = Mod::load(&engine, mod_config, Arc::clone(&clock)).map_err(fail)?;
            let first = module.start().await.map_err(fail)?;
            lock(&module.idle).push(first);
            log_info!(
                Category::Mod,
                "Mod '{}' loaded from {}: {} instances, {} KiB memory and {} ms CPU each",
                mod_config.name,
                mod_config.path,
                module.slots.available_permits(),
                mod_config.limits.memory_limit / 1024,
                mod_config.limits.cpu_ms
            );
            mods.push(Arc::new(module));
        }
        let instances: usize = mods
            .iter()
            .map(|module| module.slots.available_permits())
            .sum();
        if instances > MAX_INSTANCES {
            return Err(format!(
                "the mods have {instances} instances together, the limit is {MAX_INSTANCES}: \
                 lower mod_instances"
            ));
        }
        Ok(ModHost { mods })
    }

    /// Answers a request routed to the mod with this index.
    pub async fn handle(
        &self,
        index: usize,
        request: Request<Incoming>,
        kernel: &Kernel,
        conn: &Conn,
        keep_alive: bool,
    ) -> Response<Body> {
        let module = &self.mods[index];
        let (parts, body) = request.into_parts();
        let info = |keep_alive: bool| RequestInfo {
            method: &parts.method,
            uri: &parts.uri,
            version: parts.version,
            headers: &parts.headers,
            head_only: parts.method == Method::HEAD,
            keep_alive,
        };
        // Until the body has been read, an early answer closes the connection
        let unread = !body.is_end_stream();
        let refuse = |status: StatusCode| status_response(status, &info(false), false, None);
        let busy = |seconds: &'static str, keep_alive: bool| {
            let retry = (header::RETRY_AFTER, HeaderValue::from_static(seconds));
            status_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &info(keep_alive),
                keep_alive,
                Some(retry),
            )
        };

        // A mod that is switched off does not get its requests read either
        if lock(&module.breaker).is_off(Instant::now()) {
            return busy("5", keep_alive && !unread);
        }
        let max_body = usize::try_from(module.limits.max_body).unwrap_or(usize::MAX);
        if body.size_hint().lower() > module.limits.max_body {
            return refuse(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let read = read_body(body, max_body, &module.buffers, conn.ip);
        let (body, held) = match tokio::time::timeout(BODY_TIMEOUT, read).await {
            Ok(Ok(body)) => body,
            Ok(Err(BodyError::TooLarge)) => return refuse(StatusCode::PAYLOAD_TOO_LARGE),
            Ok(Err(BodyError::Broken)) => return refuse(StatusCode::BAD_REQUEST),
            Ok(Err(BodyError::NoRoom)) => {
                log_warn!(
                    Category::Mod,
                    "[{}] mod_buffer_limit reached: a request from {} was refused",
                    module.name,
                    conn.ip
                );
                return busy("1", false);
            }
            Err(_) => return refuse(StatusCode::REQUEST_TIMEOUT),
        };

        if !lock(&module.breaker).allows(Instant::now()) {
            return busy("5", keep_alive);
        }
        let slots = Arc::clone(&module.slots);
        let Ok(Ok(slot)) = tokio::time::timeout(QUEUE_WAIT, slots.acquire_owned()).await else {
            log_warn!(Category::Mod, "[{}] all instances are busy", module.name);
            return busy("1", keep_alive);
        };

        let mut headers = parts.headers.clone();
        // HTTP/2 carries the host in the request target; mods find it in one place
        if !headers.contains_key(header::HOST)
            && let Some(authority) = parts.uri.authority()
            && let Ok(host) = HeaderValue::from_str(authority.as_str())
        {
            headers.insert(header::HOST, host);
        }
        let request = ModRequest {
            method: parts.method.as_str().to_owned(),
            path: parts.uri.path().to_owned(),
            query: parts.uri.query().unwrap_or("").to_owned(),
            headers,
            body,
            client_ip: conn.ip.to_string(),
            held,
        };
        let call = tokio::spawn(Arc::clone(module).run(slot, request, conn.ip));
        let outcome = call.await.unwrap_or_else(|error| {
            log_error!(
                Category::Mod,
                "[{}] call failed in the kernel: {}",
                module.name,
                error
            );
            Outcome::Failed(StatusCode::INTERNAL_SERVER_ERROR)
        });

        let req = info(keep_alive);
        let blocked = |response: &Response<Body>, path: &str| {
            if response.status() == StatusCode::FORBIDDEN {
                log_warn!(
                    Category::Security,
                    "Blocked request for {} from {} (mod '{}')",
                    path,
                    conn.ip,
                    module.name
                );
            }
        };
        match outcome {
            Outcome::Failed(status) => status_response(status, &req, keep_alive, None),
            Outcome::Busy => busy("1", keep_alive),
            Outcome::Decline(draft) => {
                let mut response = serve_declined(kernel, &req).await;
                blocked(&response, parts.uri.path());
                apply_headers(response.headers_mut(), draft.headers);
                response
            }
            Outcome::Done(mut draft, held) => match draft.file.take() {
                Some(path) => {
                    let mut response = serve_named(kernel, &req, &path, draft.status).await;
                    blocked(&response, &path);
                    apply_headers(response.headers_mut(), draft.headers);
                    response
                }
                None => respond(draft, held, &req),
            },
        }
    }
}

enum BodyError {
    /// More than `mod_max_body`.
    TooLarge,
    /// The client sent a body hyper cannot read, or went away.
    Broken,
    /// The mod's buffer budget is used up.
    NoRoom,
}

/// A request body being read: one buffer, every byte of its capacity taken
/// out of the mod's buffer budget before it exists.
#[derive(Default)]
struct BodyBuffer {
    data: Vec<u8>,
    held: Option<Held>,
}

impl BodyBuffer {
    /// Makes room for `target` bytes in all.
    fn reserve(
        &mut self,
        budget: &Arc<Buffers>,
        client: IpAddr,
        target: usize,
    ) -> Result<(), BodyError> {
        let capacity = self.data.capacity();
        if target <= capacity {
            return Ok(());
        }
        let more = target - capacity;
        match &mut self.held {
            Some(held) => held.grow(more),
            None => budget.hold(client, more).map(|held| self.held = held),
        }
        .map_err(|_| BodyError::NoRoom)?;
        self.data.reserve_exact(target - self.data.len());
        Ok(())
    }
}

/// Reads a request body of at most `max` bytes. However small the pieces a
/// client sends it in, the kernel holds the body once.
async fn read_body(
    mut body: Incoming,
    max: usize,
    budget: &Arc<Buffers>,
    client: IpAddr,
) -> Result<(Bytes, Option<Held>), BodyError> {
    let mut buffer = BodyBuffer::default();
    // A declared length is reserved at once (it was checked against `max`)
    let declared = body.size_hint().upper().unwrap_or(0);
    let declared = usize::try_from(declared).unwrap_or(max).min(max);
    buffer.reserve(budget, client, declared)?;
    while let Some(frame) = body.frame().await {
        // Trailers are not passed on
        let Ok(piece) = frame.map_err(|_| BodyError::Broken)?.into_data() else {
            continue;
        };
        let length = buffer.data.len() + piece.len();
        if length > max {
            return Err(BodyError::TooLarge);
        }
        if length > buffer.data.capacity() {
            // Doubling keeps a long body from being copied over and over
            let target = (buffer.data.capacity() * 2).max(BODY_STEP).min(max);
            buffer.reserve(budget, client, target.max(length))?;
        }
        buffer.data.extend_from_slice(&piece);
    }
    Ok((Bytes::from(buffer.data), buffer.held))
}

/// A response body a mod built. It is handed to the connection in pieces, so
/// what a slow client has not taken yet stays here, where it counts against
/// the mod's buffer budget, and not in the connection's buffers.
struct HeldBody {
    data: Vec<u8>,
    sent: usize,
    _held: Option<Held>,
}

impl HttpBody for HeldBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let rest = self.data.len() - self.sent;
        if rest == 0 {
            return Poll::Ready(None);
        }
        let piece = if self.sent == 0 && rest <= RESPONSE_PIECE {
            // The usual case: the whole body, without a copy
            Bytes::from(std::mem::take(&mut self.data))
        } else {
            // Copies, so that the body's memory is free when the last piece
            // is out and does not stay alive behind a piece the client is
            // slow to take
            let end = self.sent + rest.min(RESPONSE_PIECE);
            let piece = Bytes::copy_from_slice(&self.data[self.sent..end]);
            self.sent = end;
            piece
        };
        Poll::Ready(Some(Ok(Frame::data(piece))))
    }

    fn is_end_stream(&self) -> bool {
        self.sent == self.data.len()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact((self.data.len() - self.sent) as u64)
    }
}

/// Serves the request's own path as a static file, for a mod that declined.
/// It passes the same checks as a request on no route at all.
async fn serve_declined(kernel: &Kernel, req: &RequestInfo<'_>) -> Response<Body> {
    if req.method != Method::GET && req.method != Method::HEAD {
        let allow = (header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return status_response(
            StatusCode::METHOD_NOT_ALLOWED,
            req,
            req.keep_alive,
            Some(allow),
        );
    }
    kernel.static_files.serve(req).await
}

/// Serves the file a mod named with `resp_file`, under the mod's status if it
/// set one. The path goes through the same checks as a request path.
async fn serve_named(
    kernel: &Kernel,
    req: &RequestInfo<'_>,
    path: &str,
    status: Option<u16>,
) -> Response<Body> {
    let Ok(uri) = Uri::try_from(path) else {
        return status_response(StatusCode::NOT_FOUND, req, req.keep_alive, None);
    };
    // The mod's status applies if a body belongs to it. 204, 205 and 304
    // have none and 206 describes a range only the kernel can cut: with
    // those the file is served as any file is.
    let status = status
        .and_then(|code| StatusCode::from_u16(code).ok())
        .filter(|&status| !matches!(status.as_u16(), 200 | 204 | 205 | 206 | 304));
    // A file sent as an error page is not the resource the client has cached:
    // its conditional headers must not turn the answer into "304 Not Modified"
    let mut unconditional = HeaderMap::new();
    if status.is_some()
        && let Some(encodings) = req.headers.get(header::ACCEPT_ENCODING)
    {
        unconditional.insert(header::ACCEPT_ENCODING, encodings.clone());
    }
    let get = if req.head_only {
        Method::HEAD
    } else {
        Method::GET
    };
    let file_request = RequestInfo {
        method: &get,
        uri: &uri,
        headers: if status.is_some() {
            &unconditional
        } else {
            req.headers
        },
        ..*req
    };
    let mut response = kernel.static_files.serve(&file_request).await;
    if let Some(status) = status
        && response.status() == StatusCode::OK
    {
        *response.status_mut() = status;
        // Whoever caches the error must not take it for the file
        response.headers_mut().remove(header::ETAG);
        response.headers_mut().remove(header::LAST_MODIFIED);
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    }
    response
}

/// Builds the response a mod put together.
fn respond(draft: ResponseDraft, held: Option<Held>, req: &RequestInfo<'_>) -> Response<Body> {
    let status = draft
        .status
        .and_then(|code| StatusCode::from_u16(code).ok())
        .unwrap_or(StatusCode::OK);
    let bodiless = matches!(status.as_u16(), 204 | 205 | 304);
    let length = draft.body.len();
    let mut response = Response::new(if bodiless || req.head_only {
        empty()
    } else {
        let body = HeldBody {
            data: draft.body,
            sent: 0,
            _held: held,
        };
        body.boxed_unsync()
    });
    *response.status_mut() = status;
    let headers = response.headers_mut();
    if !bodiless {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
    }
    add_security_headers(headers);
    apply_headers(headers, draft.headers);
    if !bodiless {
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    }
    add_connection_headers(headers, req.version, req.keep_alive);
    response
}

/// Adds a mod's headers to a response. A name the mod sets replaces the
/// kernel's value for it; a name the mod sets twice is sent twice.
fn apply_headers(headers: &mut HeaderMap, from_mod: Vec<(HeaderName, HeaderValue)>) {
    let mut seen: Vec<HeaderName> = Vec::new();
    for (name, value) in from_mod {
        if seen.contains(&name) {
            headers.append(name, value);
        } else {
            seen.push(name.clone());
            headers.insert(name, value);
        }
    }
}
