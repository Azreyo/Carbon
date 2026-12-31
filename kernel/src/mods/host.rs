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
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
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
use wasmtime::{
    Engine, ExternType, FuncType, Linker, Module, Store, Trap, TypedFunc, UpdateDeadline, ValType,
};

use super::api::{self, Caps, ModRequest, ModState, RequestHead, ResponseDraft};
use super::buffers::{Buffers, Held};
use super::kv::Kv;
use super::mem::{self, PAGE};
use super::supervisor::{Supervisor, Tripped};
use super::watch::{LeakReport, Sample, WatchConfig, Watcher};
use crate::config::{Config, LeakAction, ModConfig, ModLimits};
use crate::http::{
    Body, Kernel, RequestInfo, add_connection_headers, add_security_headers, empty, status_response,
};
use crate::logging::Category;
use crate::services::websocket::{Message, Reply};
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
    engine: Engine,
    /// The ticking thread, once `start` has run.
    thread: OnceLock<thread::Thread>,
}

struct ClockShared {
    running: AtomicUsize,
    stopped: AtomicBool,
}

impl Clock {
    /// A clock that does not tick yet: mods are loaded before the kernel
    /// starts its threads.
    fn new(engine: Engine) -> Clock {
        Clock {
            shared: Arc::new(ClockShared {
                running: AtomicUsize::new(0),
                stopped: AtomicBool::new(false),
            }),
            engine,
            thread: OnceLock::new(),
        }
    }

    /// Starts the ticking thread. No mod may run before this.
    fn start(&self) -> std::io::Result<()> {
        if self.thread.get().is_some() {
            return Ok(());
        }
        let ticker = Arc::clone(&self.shared);
        let engine = self.engine.clone();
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
        let _ = self.thread.set(handle.thread().clone());
        Ok(())
    }

    fn wake(&self) {
        if let Some(thread) = self.thread.get() {
            thread.unpark();
        }
    }

    /// Keeps the clock ticking until the returned guard is dropped.
    fn run(&self) -> Running<'_> {
        if self.shared.running.fetch_add(1, Ordering::SeqCst) == 0 {
            self.wake();
        }
        Running(self)
    }
}

impl Drop for Clock {
    fn drop(&mut self) {
        self.shared.stopped.store(true, Ordering::Relaxed);
        self.wake();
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
    on_ws_open: Option<TypedFunc<(), i32>>,
    on_ws_message: Option<TypedFunc<i32, i32>>,
    on_ws_close: Option<TypedFunc<(), i32>>,
    watcher: Watcher,
    served: u64,
}

/// What a mod is called for. Each call is one request or one event of a
/// WebSocket connection, under the same limits.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Call {
    Request,
    WsOpen,
    /// A message of this kind (`api::WS_TEXT` or `api::WS_BINARY`).
    WsMessage(i32),
    WsClose,
}

impl Call {
    fn export(self) -> &'static str {
        match self {
            Call::Request => "carbon_on_request",
            Call::WsOpen => "carbon_on_ws_open",
            Call::WsMessage(_) => "carbon_on_ws_message",
            Call::WsClose => "carbon_on_ws_close",
        }
    }
}

/// How a call into a mod ended.
enum Outcome {
    /// The mod built the response.
    Done(ResponseDraft, Option<Held>),
    /// The mod returned 1. For a request: the kernel serves the path as a
    /// static file. For a WebSocket event: the connection is refused or closed.
    Decline(ResponseDraft, Option<Held>),
    /// The mod failed; the kernel answers with this status.
    Failed(StatusCode),
    /// The mod's answer does not fit in its buffer budget right now.
    Busy,
}

struct Mod {
    name: Arc<str>,
    /// The file it was loaded from, for the log.
    path: Box<str>,
    module: Module,
    linker: Linker<ModState>,
    limits: ModLimits,
    watch: WatchConfig,
    /// One permit per instance that may exist.
    slots: Arc<Semaphore>,
    idle: Mutex<Vec<Instance>>,
    breaker: Mutex<Supervisor>,
    clock: Arc<Clock>,
    exports_ws_close: bool,
    /// Numbers its WebSocket connections. Each mod has its own, so none
    /// learns how busy the others are.
    next_connection: AtomicI64,
    /// `mod_buffer_limit`: kernel memory holding this mod's request and
    /// response bodies.
    buffers: Arc<Buffers>,
    /// The data its instances share, if it has the `kv` capability.
    kv: Option<Arc<Kv>>,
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
        // The image instances get their first memory from is made now: later
        // the sandbox no longer lets the kernel create the file it lives in
        module
            .initialize_copy_on_write_image()
            .map_err(|e| reason(&e))?;

        let instances = match config.limits.instances {
            0 => thread::available_parallelism()
                .map_or(1, usize::from)
                .min(64),
            count => count as usize,
        };
        let exports_ws_close = module.get_export(Call::WsClose.export()).is_some();
        Ok(Mod {
            name: config.name.as_str().into(),
            path: config.path.as_str().into(),
            module,
            linker,
            limits: config.limits.clone(),
            watch: WatchConfig::for_quota(config.limits.memory_limit),
            slots: Arc::new(Semaphore::new(instances)),
            idle: Mutex::new(Vec::with_capacity(instances)),
            breaker: Mutex::new(Supervisor::default()),
            clock,
            exports_ws_close,
            next_connection: AtomicI64::new(1),
            buffers: Buffers::new(
                usize::try_from(config.limits.buffer_limit).unwrap_or(usize::MAX),
                usize::try_from(config.limits.max_body.max(config.limits.max_response))
                    .unwrap_or(usize::MAX),
            ),
            kv: config
                .caps
                .kv
                .then(|| Kv::new(usize::try_from(config.limits.kv_limit).unwrap_or(usize::MAX))),
        })
    }

    /// Starts a fresh instance: instantiates the module, checks the ABI
    /// version and runs `carbon_init`. The mod's code runs under its limits.
    async fn start(&self) -> Result<Instance, String> {
        let quota = usize::try_from(self.limits.memory_limit).unwrap_or(usize::MAX);
        let max_response = usize::try_from(self.limits.max_response).unwrap_or(usize::MAX);
        let mut state = ModState::new(Arc::clone(&self.name), quota, max_response);
        state.kv = self.kv.clone();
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
        // The signatures were checked when the module was loaded
        let on_ws_open = instance
            .get_typed_func::<(), i32>(&mut store, Call::WsOpen.export())
            .ok();
        let on_ws_message = instance
            .get_typed_func::<i32, i32>(&mut store, Call::WsMessage(0).export())
            .ok();
        let on_ws_close = instance
            .get_typed_func::<(), i32>(&mut store, Call::WsClose.export())
            .ok();
        // Nothing a mod allocated per request or wrote as a response while
        // starting is kept
        drop(store.data_mut().end());
        Ok(Instance {
            store,
            on_request,
            on_ws_open,
            on_ws_message,
            on_ws_close,
            watcher: Watcher::new(self.watch, Instant::now()),
            served: 0,
        })
    }

    fn cpu_budget(&self) -> Duration {
        Duration::from_millis(self.limits.cpu_ms.into())
    }

    /// Records a failure. `client` is the one whose request it happened on.
    fn failed(&self, client: Option<IpAddr>) {
        let tripped = lock(&self.breaker).failure(client, Instant::now());
        match tripped {
            Tripped::No => {}
            Tripped::Mod(pause) => log_error!(
                Category::Mod,
                "[{}] keeps failing: switched off for {} s",
                self.name,
                pause.as_secs()
            ),
            Tripped::Client(client, pause) => log_warn!(
                Category::Mod,
                "[{}] keeps failing for {}: its requests are refused for {} s",
                self.name,
                client,
                pause.as_secs()
            ),
        }
    }

    /// Runs one request in an instance. Owns the slot until it is done, so it
    /// finishes and puts the instance back even if the client has gone away.
    async fn run(
        self: Arc<Self>,
        slot: OwnedSemaphorePermit,
        request: ModRequest,
        client: IpAddr,
        call: Call,
    ) -> Outcome {
        let idle = lock(&self.idle).pop();
        let mut instance = match idle {
            Some(instance) => instance,
            None => match self.start().await {
                Ok(instance) => instance,
                Err(error) => {
                    log_error!(Category::Mod, "[{}] {}", self.name, error);
                    // No request is to blame for an instance that does not start
                    self.failed(None);
                    return Outcome::Failed(StatusCode::INTERNAL_SERVER_ERROR);
                }
            },
        };

        let refused = instance.store.data().memory_refusals();
        instance.store.data_mut().begin(request, self.cpu_budget());
        instance.store.set_epoch_deadline(1);
        let result = {
            let _running = self.clock.run();
            let store = &mut instance.store;
            match call {
                Call::Request => instance.on_request.call_async(store, ()).await,
                Call::WsOpen => match &instance.on_ws_open {
                    Some(function) => function.call_async(store, ()).await,
                    None => Ok(api::DONE),
                },
                Call::WsMessage(kind) => match &instance.on_ws_message {
                    Some(function) => function.call_async(store, kind).await,
                    // Refused at startup for a mod on a ws_route
                    None => Ok(api::DECLINE),
                },
                Call::WsClose => match &instance.on_ws_close {
                    // Whatever it returns, the connection is gone
                    Some(function) => function.call_async(store, ()).await.map(|_| api::DONE),
                    None => Ok(api::DONE),
                },
            }
        };
        let mut draft = instance.store.data_mut().end();

        let outcome = match result {
            Ok(code @ (api::DONE | api::DECLINE)) => {
                if self.keep(&mut instance, refused, client) {
                    lock(&self.idle).push(instance);
                }
                // A body is sent for a request the mod answered itself and
                // for a WebSocket connection it refused; otherwise it is dropped
                let sends_body = match call {
                    Call::Request => code == api::DONE && draft.file.is_none(),
                    Call::WsOpen => code == api::DECLINE,
                    Call::WsMessage(_) | Call::WsClose => false,
                };
                if !sends_body {
                    draft.body = Vec::new();
                }
                if call == Call::WsClose {
                    draft.ws = Vec::new();
                    draft.ws_bytes = 0;
                }
                // From here on the body and the messages wait for their
                // client outside the instance, so they have to fit in the
                // mod's buffer budget
                match self.buffers.hold(client, draft.body.len() + draft.ws_bytes) {
                    Ok(held) if code == api::DECLINE => Outcome::Decline(draft, held),
                    Ok(held) => Outcome::Done(draft, held),
                    Err(_) => {
                        log_warn!(
                            Category::Mod,
                            "[{}] mod_buffer_limit reached: a response of {} bytes was dropped",
                            self.name,
                            draft.body.len() + draft.ws_bytes
                        );
                        Outcome::Busy
                    }
                }
            }
            Ok(other) => {
                // A mod that does not keep to the ABI is as broken as one that crashes
                drop(instance);
                self.failed(Some(client));
                log_error!(
                    Category::Mod,
                    "[{}] {} returned {}, which means nothing",
                    self.name,
                    call.export(),
                    other
                );
                Outcome::Failed(StatusCode::INTERNAL_SERVER_ERROR)
            }
            Err(error) => {
                // Whatever state the instance is in, nobody will see it again
                drop(instance);
                self.failed(Some(client));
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
    fn keep(&self, instance: &mut Instance, refused_before: u64, client: IpAddr) -> bool {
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
            lock(&self.breaker).success(client, Instant::now());
            return false;
        }
        lock(&self.breaker).success(client, Instant::now());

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
            "ws_send" | "ws_close" | "ws_conn_id" if !caps.ws => "ws",
            "kv_get" | "kv_set" | "kv_delete" | "kv_add" if !caps.kv => "kv",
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
    // The WebSocket handlers are optional, but not their signatures
    let i32s = |count: usize| std::iter::repeat_n(ValType::I32, count);
    for (call, params) in [
        (Call::WsOpen, 0),
        (Call::WsMessage(0), 1),
        (Call::WsClose, 0),
    ] {
        let expected = FuncType::new(module.engine(), i32s(params), i32s(1));
        match module.get_export(call.export()) {
            None => {}
            Some(ExternType::Func(found)) if FuncType::eq(&found, &expected) => {}
            Some(_) => {
                return Err(format!(
                    "exports {} with the wrong signature",
                    call.export()
                ));
            }
        }
    }
    Ok(())
}

/// All mods of the server.
pub struct ModHost {
    mods: Vec<Arc<Mod>>,
    clock: Option<Arc<Clock>>,
}

impl ModHost {
    /// Reads, checks and compiles every configured mod. No code of a mod
    /// runs here and no thread is started: this is the part of the start that
    /// happens before the kernel enters its sandbox, which afterwards forbids
    /// new executable memory. [`ModHost::start`] must follow.
    pub fn load(config: &Config) -> Result<ModHost, String> {
        if config.mods.is_empty() {
            return Ok(ModHost {
                mods: Vec::new(),
                clock: None,
            });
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
        let clock = Arc::new(Clock::new(engine.clone()));

        let mut mods = Vec::with_capacity(config.mods.len());
        for mod_config in &config.mods {
            let fail =
                |error: String| format!("mod '{}' ({}): {error}", mod_config.name, mod_config.path);
            let module = Mod::load(&engine, mod_config, Arc::clone(&clock)).map_err(fail)?;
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
        let host = ModHost {
            mods,
            clock: Some(clock),
        };
        for route in &config.ws_routes {
            if !host.handles_ws(route.module) {
                return Err(format!(
                    "mod '{}' is on a ws_route but does not export {}",
                    config.mods[route.module].name,
                    Call::WsMessage(0).export()
                ));
            }
        }
        Ok(host)
    }

    /// Starts one instance of each mod, so a mod that cannot run is found at
    /// startup and not by the first visitor.
    pub async fn start(&self) -> Result<(), String> {
        if let Some(clock) = &self.clock {
            clock
                .start()
                .map_err(|e| format!("cannot start the mod clock: {e}"))?;
        }
        for module in &self.mods {
            let first = module
                .start()
                .await
                .map_err(|error| format!("mod '{}' ({}): {error}", module.name, module.path))?;
            lock(&module.idle).push(first);
            log_info!(
                Category::Mod,
                "Mod '{}' loaded from {}: {} instances, {} KiB memory and {} ms CPU each",
                module.name,
                module.path,
                module.slots.available_permits(),
                module.limits.memory_limit / 1024,
                module.limits.cpu_ms
            );
        }
        Ok(())
    }

    /// Answers a request routed to the mod with this index.
    pub async fn handle(
        &self,
        index: usize,
        request: Request<Incoming>,
        kernel: &Kernel,
        client: IpAddr,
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

        // A mod that is switched off does not get its requests read either,
        // and neither does a client the mod keeps failing for
        if lock(&module.breaker).is_off(client, Instant::now()) {
            return busy("5", keep_alive && !unread);
        }
        let max_body = usize::try_from(module.limits.max_body).unwrap_or(usize::MAX);
        if body.size_hint().lower() > module.limits.max_body {
            return refuse(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let read = read_body(body, max_body, &module.buffers, client);
        let (body, held) = match tokio::time::timeout(BODY_TIMEOUT, read).await {
            Ok(Ok(body)) => body,
            Ok(Err(BodyError::TooLarge)) => return refuse(StatusCode::PAYLOAD_TOO_LARGE),
            Ok(Err(BodyError::Broken)) => return refuse(StatusCode::BAD_REQUEST),
            Ok(Err(BodyError::NoRoom)) => {
                log_warn!(
                    Category::Mod,
                    "[{}] mod_buffer_limit reached: a request from {} was refused",
                    module.name,
                    client
                );
                return busy("1", false);
            }
            Err(_) => return refuse(StatusCode::REQUEST_TIMEOUT),
        };

        if !lock(&module.breaker).allows(client, Instant::now()) {
            return busy("5", keep_alive);
        }
        let slots = Arc::clone(&module.slots);
        let Ok(Ok(slot)) = tokio::time::timeout(QUEUE_WAIT, slots.acquire_owned()).await else {
            log_warn!(Category::Mod, "[{}] all instances are busy", module.name);
            return busy("1", keep_alive);
        };

        let request = ModRequest {
            head: request_head(&parts.method, &parts.uri, &parts.headers, client),
            body,
            held,
            ws: None,
        };
        let call = tokio::spawn(Arc::clone(module).run(slot, request, client, Call::Request));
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
                    client,
                    module.name
                );
            }
        };
        match outcome {
            Outcome::Failed(status) => status_response(status, &req, keep_alive, None),
            Outcome::Busy => busy("1", keep_alive),
            Outcome::Decline(draft, _) => {
                let mut response = serve_declined(kernel, &req).await;
                blocked(&response, parts.uri.path());
                not_for_shared_caches(response.headers_mut());
                apply_headers(response.headers_mut(), draft.headers);
                response
            }
            Outcome::Done(mut draft, held) => match draft.file.take() {
                Some(path) => {
                    let mut response = serve_named(kernel, &req, &path, draft.status).await;
                    blocked(&response, &path);
                    not_for_shared_caches(response.headers_mut());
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

/// What a mod is told about the request that it answers or that opened a
/// WebSocket connection.
fn request_head(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    client: IpAddr,
) -> Arc<RequestHead> {
    let mut headers = headers.clone();
    // HTTP/2 carries the host in the request target; mods find it in one place
    if !headers.contains_key(header::HOST)
        && let Some(authority) = uri.authority()
        && let Ok(host) = HeaderValue::from_str(authority.as_str())
    {
        headers.insert(header::HOST, host);
    }
    Arc::new(RequestHead {
        method: method.as_str().to_owned(),
        path: uri.path().to_owned(),
        query: uri.query().unwrap_or("").to_owned(),
        headers,
        client_ip: client.to_string(),
    })
}

/// Whether the client's upgrade request offered this subprotocol.
fn offers_protocol(request: &HeaderMap, protocol: &HeaderValue) -> bool {
    let offered = request.get_all(header::SEC_WEBSOCKET_PROTOCOL).iter();
    offered
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|offer| offer.trim().as_bytes() == protocol.as_bytes())
}

/// How often and how far apart a busy mod is told that a connection ended.
const CLOSE_EVENT_TRIES: u32 = 3;
const CLOSE_EVENT_PAUSE: Duration = Duration::from_secs(1);

// WebSocket close codes the kernel sends for a mod.
const CLOSE_NORMAL: u16 = 1000;
const CLOSE_TOO_BIG: u16 = 1009;
const CLOSE_MOD_FAILED: u16 = 1011;
const CLOSE_TRY_LATER: u16 = 1013;

/// A WebSocket connection whose events go to a mod. The connection itself
/// (frames, pings, the close handshake) stays with the kernel.
#[derive(Clone)]
pub struct WsSession {
    module: Arc<Mod>,
    head: Arc<RequestHead>,
    client: IpAddr,
    /// The connection's number, the same in all its events.
    id: i64,
}

/// The mod's answer to a request to open a WebSocket connection.
pub enum WsOpen {
    /// The connection is open. The headers go into the handshake response,
    /// the reply is sent first.
    Accepted(WsSession, Vec<(HeaderName, HeaderValue)>, Reply),
    Refused(Response<Body>),
}

/// Why an event did not reach the mod.
enum Unserved {
    /// The mod is switched off for a while.
    Off,
    /// No free instance or no room in the buffer budget.
    Busy,
    Failed,
}

impl Mod {
    /// Runs one WebSocket event in an instance, under the limits of a request.
    async fn event(
        self: &Arc<Self>,
        session: &WsSession,
        call: Call,
        body: Bytes,
    ) -> Result<Outcome, Unserved> {
        let allowed = {
            let mut breaker = lock(&self.breaker);
            match call {
                // Also for a client the mod is refused to: see `allows_anyone`
                Call::WsClose => breaker.allows_anyone(Instant::now()),
                _ => breaker.allows(session.client, Instant::now()),
            }
        };
        if !allowed {
            return Err(Unserved::Off);
        }
        let held = self
            .buffers
            .hold(session.client, body.len())
            .map_err(|_| Unserved::Busy)?;
        let slots = Arc::clone(&self.slots);
        let Ok(Ok(slot)) = tokio::time::timeout(QUEUE_WAIT, slots.acquire_owned()).await else {
            log_warn!(Category::Mod, "[{}] all instances are busy", self.name);
            return Err(Unserved::Busy);
        };
        let request = ModRequest {
            head: Arc::clone(&session.head),
            body,
            held,
            ws: Some(session.id),
        };
        let run = Arc::clone(self).run(slot, request, session.client, call);
        match tokio::spawn(run).await {
            Ok(Outcome::Busy) => Err(Unserved::Busy),
            Ok(Outcome::Failed(_)) | Err(_) => Err(Unserved::Failed),
            Ok(outcome) => Ok(outcome),
        }
    }
}

/// Turns what a mod queued in an event into what the connection sends.
fn ws_reply(draft: ResponseDraft, held: Option<Held>, closes: bool) -> Reply {
    let messages = draft.ws.into_iter().filter_map(|(kind, payload)| {
        let payload = Bytes::from(payload);
        match kind {
            // Checked to be UTF-8 when the mod queued it
            api::WS_TEXT => payload.try_into().ok().map(Message::Text),
            _ => Some(Message::Binary(payload)),
        }
    });
    Reply {
        messages: messages.collect(),
        close: draft
            .ws_close
            .or_else(|| closes.then(|| (CLOSE_NORMAL, String::new()))),
        held,
    }
}

impl WsSession {
    /// The largest message the mod takes (`mod_max_body`).
    pub fn max_message(&self) -> usize {
        usize::try_from(self.module.limits.max_body).unwrap_or(usize::MAX)
    }

    /// The most the mod answers one event with (`mod_max_response`).
    pub fn max_reply(&self) -> usize {
        usize::try_from(self.module.limits.max_response).unwrap_or(usize::MAX)
    }

    /// Hands a message to the mod. `Err` is the code to close the connection with.
    pub async fn message(&self, message: Message) -> Result<Reply, u16> {
        let (kind, body) = match message {
            Message::Text(text) => (api::WS_TEXT, Bytes::from(text)),
            Message::Binary(data) => (api::WS_BINARY, data),
        };
        if body.len() as u64 > self.module.limits.max_body {
            return Err(CLOSE_TOO_BIG);
        }
        match self.module.event(self, Call::WsMessage(kind), body).await {
            Ok(Outcome::Done(draft, held)) => Ok(ws_reply(draft, held, false)),
            Ok(Outcome::Decline(draft, held)) => Ok(ws_reply(draft, held, true)),
            Err(Unserved::Off | Unserved::Busy) => Err(CLOSE_TRY_LATER),
            Ok(_) | Err(Unserved::Failed) => Err(CLOSE_MOD_FAILED),
        }
    }

    /// Tells the mod that the connection is gone. A busy mod is asked again
    /// a few times; a mod that is switched off or fails is not told.
    pub async fn closed(&self) {
        if !self.module.exports_ws_close {
            return;
        }
        for attempt in 0..CLOSE_EVENT_TRIES {
            if attempt > 0 {
                tokio::time::sleep(CLOSE_EVENT_PAUSE).await;
            }
            match self.module.event(self, Call::WsClose, Bytes::new()).await {
                Err(Unserved::Busy) => {}
                _ => return,
            }
        }
        log_warn!(
            Category::Mod,
            "[{}] too busy to be told that connection {} has ended",
            self.module.name,
            self.id
        );
    }

    /// The address of the client.
    pub fn client(&self) -> IpAddr {
        self.client
    }

    /// The mod's buffer budget, which also pays for a message while it arrives.
    pub fn buffers(&self) -> Arc<Buffers> {
        Arc::clone(&self.module.buffers)
    }
}

/// The open event of a connection, while the mod is asked. The request that
/// waits for it is dropped when the client goes away, but the event runs to
/// its end: a mod that accepted the connection meanwhile would never hear
/// that it is gone. Dropped unfinished, this tells the mod once the event
/// is done.
struct Opening {
    event: Option<tokio::task::JoinHandle<Result<Outcome, Unserved>>>,
    session: WsSession,
}

impl Opening {
    async fn outcome(&mut self) -> Result<Outcome, Unserved> {
        let Some(event) = self.event.as_mut() else {
            return Err(Unserved::Failed);
        };
        let outcome = event.await.unwrap_or(Err(Unserved::Failed));
        self.event = None;
        outcome
    }
}

impl Drop for Opening {
    fn drop(&mut self) {
        let Some(event) = self.event.take() else {
            return;
        };
        // No runtime: the server is ending, and nobody is told anything
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let session = self.session.clone();
        runtime.spawn(async move {
            if matches!(event.await, Ok(Ok(Outcome::Done(..)))) {
                session.closed().await;
            }
        });
    }
}

impl ModHost {
    /// Whether the mod with this index handles WebSocket messages.
    fn handles_ws(&self, index: usize) -> bool {
        let module = &self.mods[index].module;
        module.get_export(Call::WsMessage(0).export()).is_some()
    }

    /// Asks the mod on a `ws_route` whether a connection may be opened. The
    /// request has passed the kernel's own handshake checks.
    pub async fn ws_open<B>(&self, index: usize, request: &Request<B>, client: IpAddr) -> WsOpen {
        let module = &self.mods[index];
        let session = WsSession {
            module: Arc::clone(module),
            head: request_head(request.method(), request.uri(), request.headers(), client),
            client,
            id: module.next_connection.fetch_add(1, Ordering::Relaxed),
        };
        let req = RequestInfo::of(request, false);
        let refuse = |status: StatusCode| {
            let retry = (status == StatusCode::SERVICE_UNAVAILABLE)
                .then(|| (header::RETRY_AFTER, HeaderValue::from_static("1")));
            WsOpen::Refused(status_response(status, &req, false, retry))
        };
        let mut opening = Opening {
            event: Some(tokio::spawn({
                let session = session.clone();
                async move {
                    let module = Arc::clone(&session.module);
                    module.event(&session, Call::WsOpen, Bytes::new()).await
                }
            })),
            session: session.clone(),
        };
        match opening.outcome().await {
            Ok(Outcome::Done(draft, held)) => {
                // The handshake headers belong to the kernel, except the
                // choice of a subprotocol
                let mut headers = draft.headers.clone();
                let mut chosen = false;
                headers.retain(|(name, value)| {
                    if name == header::SEC_WEBSOCKET_PROTOCOL {
                        // One subprotocol, and one the client offered
                        let keep = !chosen && offers_protocol(request.headers(), value);
                        chosen |= keep;
                        return keep;
                    }
                    !name.as_str().starts_with("sec-websocket-")
                });
                WsOpen::Accepted(session, headers, ws_reply(draft, held, false))
            }
            Ok(Outcome::Decline(mut draft, held)) => {
                draft.status.get_or_insert(StatusCode::FORBIDDEN.as_u16());
                WsOpen::Refused(respond(draft, held, &req))
            }
            Err(Unserved::Off | Unserved::Busy) => refuse(StatusCode::SERVICE_UNAVAILABLE),
            Ok(_) | Err(Unserved::Failed) => refuse(StatusCode::INTERNAL_SERVER_ERROR),
        }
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
/// A file that is sent because a mod let it through may be one the mod let
/// through for this client only (it checked a cookie, a token, an address).
/// The kernel cannot tell, so it does not call the file public: a cache
/// between server and clients would hand it to the next client without
/// asking the mod. A mod whose files are for everyone sets `Cache-Control`
/// itself; its headers are applied after this.
fn not_for_shared_caches(headers: &mut HeaderMap) {
    if headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, max-age=86400"),
        );
    }
}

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
