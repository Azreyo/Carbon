//! What the kernel process can and cannot do once it is in its sandbox.
//!
//! The sandbox cannot be left, so this is not a test in the usual harness:
//! the program starts itself again as a child, the child enters the sandbox
//! and tries things, the parent cleans up after it.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::process::{Command, ExitCode};
use std::sync::mpsc;

use carbon::config::LogMode;
use carbon::logging::{self, MAX_FILE_SIZE};
use carbon::sandbox::{self, Plan};
use carbon::{log_info, logging::Category};
use rustix::fs::{OFlags, SealFlags, fcntl_add_seals, fcntl_getfl, fcntl_setfl};
use rustix::io::{fcntl_dupfd_cloexec, fcntl_getfd};
use rustix::net::{AddressFamily, SendFlags, SocketType, ipproto, send, sendto, socket, sockopt};

const CHILD: &str = "CARBON_SANDBOX_TEST_DIR";
/// Set for the child that starts a thread before it asks for the sandbox.
const LATE: &str = "CARBON_SANDBOX_TEST_LATE";

/// A module with one function `f` that does nothing.
const MODULE: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // header
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // one type: () -> ()
    0x03, 0x02, 0x01, 0x00, // one function of that type
    0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00, // exported as "f"
    0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // its body: end
];

fn main() -> ExitCode {
    if std::env::var_os(LATE).is_some() {
        return late();
    }
    match std::env::var_os(CHILD) {
        Some(dir) => child(Path::new(&dir)),
        None => parent(),
    }
}

fn parent() -> ExitCode {
    let dir = std::env::temp_dir().join(format!("carbon-sandbox-test-{}", std::process::id()));
    let made = fs::create_dir_all(dir.join("www/sub"))
        .and_then(|()| fs::create_dir_all(dir.join("log")))
        .and_then(|()| fs::write(dir.join("www/sub/page.html"), "page"))
        .and_then(|()| fs::write(dir.join("secret.txt"), "secret"));
    if let Err(error) = made {
        eprintln!("cannot prepare {}: {error}", dir.display());
        return ExitCode::FAILURE;
    }
    let inside =
        std::env::current_exe().and_then(|exe| Command::new(exe).env(CHILD, &dir).status());
    let _ = fs::remove_dir_all(&dir);
    let late = std::env::current_exe().and_then(|exe| Command::new(exe).env(LATE, "1").status());
    let mut code = ExitCode::SUCCESS;
    for status in [inside, late] {
        match status {
            Ok(status) if status.success() => {}
            Ok(status) => {
                eprintln!("the sandboxed process failed: {status}");
                code = ExitCode::FAILURE;
            }
            Err(error) => {
                eprintln!("cannot start the sandboxed process: {error}");
                code = ExitCode::FAILURE;
            }
        }
    }
    code
}

/// A thread that runs before the sandbox would stay outside its file and
/// network rules, so the sandbox is not entered at all.
fn late() -> ExitCode {
    let (stop, stopped) = mpsc::channel::<()>();
    let thread = std::thread::spawn(move || stopped.recv());
    let entered = sandbox::enter(&Plan::default());
    drop(stop);
    let _ = thread.join();
    let mut t = Checks { failed: 0 };
    t.check(
        "not entered when a thread already runs",
        entered.is_err(),
        &entered,
    );
    t.code()
}

struct Checks {
    failed: u32,
}

impl Checks {
    fn check(&mut self, name: &str, passed: bool, detail: &dyn std::fmt::Debug) {
        if passed {
            println!("[PASS] sandbox: {name}");
        } else {
            println!("[FAIL] sandbox: {name} -- {detail:?}");
            self.failed += 1;
        }
    }

    /// The thing worked.
    fn works<T, E: std::fmt::Debug>(&mut self, name: &str, result: &Result<T, E>) {
        self.check(name, result.is_ok(), &result.as_ref().err());
    }

    /// The thing was refused, and by the sandbox.
    fn refused<T>(&mut self, name: &str, result: &std::io::Result<T>) {
        let kind = result.as_ref().err().map(std::io::Error::kind);
        self.check(name, kind == Some(ErrorKind::PermissionDenied), &kind);
    }

    fn code(&self) -> ExitCode {
        if self.failed == 0 {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    }
}

/// A result of rustix as one of the standard library.
fn os<T>(result: rustix::io::Result<T>) -> std::io::Result<T> {
    result.map_err(Into::into)
}

/// Sends on a connection to the backend and returns what arrived, with the
/// backend's end of the connection, which stays open as long as it is held.
fn echo(mut stream: &TcpStream, backend: &TcpListener) -> std::io::Result<([u8; 4], TcpStream)> {
    let (mut peer, _) = backend.accept()?;
    stream.write_all(b"ping")?;
    let mut buffer = [0; 4];
    peer.read_exact(&mut buffer)?;
    Ok((buffer, peer))
}

/// The system calls that are allowed for some arguments only: what the
/// server passes works, the rest of what the call can do is refused.
fn argument_checks(t: &mut Checks, connected: Option<&TcpStream>, backend: SocketAddrV4) {
    let (inet, stream) = (AddressFamily::INET, SocketType::STREAM);

    // The port rules are for TCP, so no other protocol may carry a stream
    let tcp = os(socket(inet, stream, Some(ipproto::TCP)));
    t.works("a TCP socket is made", &tcp);
    t.works(
        "a TCP socket is made without naming the protocol",
        &os(socket(inet, stream, None)),
    );
    t.refused(
        "no MPTCP socket",
        &os(socket(inet, stream, Some(ipproto::MPTCP))),
    );
    t.refused(
        "no SCTP socket",
        &os(socket(inet, stream, Some(ipproto::SCTP))),
    );

    // Sending with an address is how TCP Fast Open connects, past the port rules
    let quiet = SendFlags::NOSIGNAL;
    if let Some(connection) = connected {
        t.works(
            "data is sent on a connection",
            &os(send(connection, b"more", quiet)),
        );
        t.refused(
            "nothing is sent to an address on a connection",
            &os(sendto(connection, b"more", quiet, &backend)),
        );
    }
    let Ok(tcp) = tcp else {
        return;
    };
    t.refused(
        "nothing is sent to an address without a connection",
        &os(sendto(&tcp, b"x", quiet, &backend)),
    );

    t.works(
        "TCP_NODELAY is set",
        &os(sockopt::set_tcp_nodelay(&tcp, true)),
    );
    t.works(
        "SO_REUSEADDR is set",
        &os(sockopt::set_socket_reuseaddr(&tcp, true)),
    );
    t.refused(
        "the congestion control is not chosen",
        &os(sockopt::set_tcp_congestion(&tcp, "reno")),
    );
    t.refused(
        "no other socket option is set",
        &os(sockopt::set_socket_keepalive(&tcp, true)),
    );

    let flags = os(fcntl_getfl(&tcp));
    t.works("the flags of a descriptor are read", &flags);
    let flags = flags.unwrap_or(OFlags::empty());
    t.works(
        "a descriptor is made non-blocking",
        &os(fcntl_setfl(&tcp, flags | OFlags::NONBLOCK)),
    );
    t.works("close-on-exec is read", &os(fcntl_getfd(&tcp)));
    t.works(
        "a descriptor is duplicated",
        &os(fcntl_dupfd_cloexec(&tcp, 3)),
    );
    t.refused(
        "no signal is asked for when a descriptor is ready",
        &os(fcntl_setfl(&tcp, flags | OFlags::ASYNC)),
    );
    t.refused(
        "no other fcntl command",
        &os(fcntl_add_seals(&tcp, SealFlags::SEAL)),
    );
}

fn local(listener: &TcpListener) -> u16 {
    listener.local_addr().map_or(0, |addr| addr.port())
}

fn child(dir: &Path) -> ExitCode {
    let www = dir.join("www");
    let log = dir.join("log");
    let log_file = log.join("server.log");

    // Before: what a server does at startup
    let backend = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a backend");
    let stranger = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("another server");
    let free = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a free port");
    let listen_port = local(&free);
    drop(free);
    // A log file that is due for rotation, without writing 100 MB
    fs::File::create(&log_file)
        .and_then(|file| file.set_len(MAX_FILE_SIZE))
        .expect("a full log file");
    logging::init(LogMode::Classic, &log_file.to_string_lossy()).expect("logging");
    let engine = wasmtime::Engine::default();
    let module = wasmtime::Module::new(&engine, MODULE).expect("a module");
    module.initialize_copy_on_write_image().expect("an image");

    let plan = Plan {
        read: vec![www.clone()],
        write: Some(log.clone()),
        listen: vec![listen_port],
        connect: vec![local(&backend)],
    };
    let report = match sandbox::enter(&plan) {
        Ok(report) => report,
        Err(error) => {
            println!("[FAIL] sandbox: entered -- {error}");
            return ExitCode::FAILURE;
        }
    };
    println!("       sandbox on this system: {report:?}");
    let mut t = Checks { failed: 0 };

    // What a server needs still works
    t.works(
        "a file below the web root is read",
        &fs::read(www.join("sub/page.html")),
    );
    t.works("a thread starts", &std::thread::spawn(|| 1).join());
    t.works(
        "the listen port is bound",
        &TcpListener::bind((Ipv4Addr::LOCALHOST, listen_port)),
    );
    let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, local(&backend)));
    t.works("a backend is reached", &stream);
    let echoed = match &stream {
        Ok(stream) => echo(stream, &backend),
        Err(error) => Err(error.kind().into()),
    };
    t.check(
        "data flows on that connection",
        echoed.as_ref().is_ok_and(|(data, _)| data == b"ping"),
        &echoed,
    );
    let ran =
        wasmtime::Instance::new(&mut wasmtime::Store::new(&engine, ()), &module, &[]).map(|_| ());
    t.works("a mod compiled before still gets instances", &ran);
    log_info!(Category::General, "a line that rotates the log");
    let rotated = fs::metadata(log.join("server.log.1")).map(|m| m.len());
    let fresh = fs::metadata(&log_file).map(|m| m.len());
    t.check(
        "the log file is rotated",
        rotated.as_ref().ok() == Some(&MAX_FILE_SIZE) && fresh.as_ref().is_ok_and(|n| *n < 4096),
        &(rotated, fresh),
    );

    // What an intruder would want does not
    if report.files {
        t.refused(
            "a file outside the web root is not read",
            &fs::read(dir.join("secret.txt")),
        );
        t.refused("the password file is not read", &fs::read("/etc/passwd"));
        t.refused("a directory outside is not listed", &fs::read_dir("/"));
        t.refused(
            "/proc is not read",
            &fs::read_to_string("/proc/self/environ"),
        );
        t.refused(
            "the web root is not written to",
            &fs::write(www.join("new.html"), "x"),
        );
        t.refused(
            "a page is not changed",
            &fs::write(www.join("sub/page.html"), "x"),
        );
        t.refused(
            "a page is not removed",
            &fs::remove_file(www.join("sub/page.html")),
        );
        t.refused(
            "a log file is not moved into the web root",
            &fs::rename(log.join("server.log.1"), www.join("moved")),
        );
        t.refused("the log directory is not read", &fs::read(&log_file));
        let run = Command::new("/bin/true").status();
        t.check("no program is started", run.is_err(), &run);
    }
    if report.network {
        t.refused(
            "another port is not listened on",
            &TcpListener::bind((Ipv4Addr::LOCALHOST, 0)),
        );
        t.refused(
            "a port that is no backend is not connected to",
            &TcpStream::connect((Ipv4Addr::LOCALHOST, local(&stranger))),
        );
    }
    if report.syscalls {
        t.refused(
            "no datagram socket",
            &UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)),
        );
        let compiled = wasmtime::Module::new(&engine, MODULE);
        t.check(
            "no new executable code: compiling a mod now fails",
            compiled.is_err(),
            &compiled.is_ok(),
        );
        argument_checks(
            &mut t,
            stream.as_ref().ok(),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, local(&backend)),
        );
    }
    for what in report.missing() {
        println!("[SKIP] sandbox: not enforced on this system: {what}");
    }
    logging::shutdown();
    t.code()
}
