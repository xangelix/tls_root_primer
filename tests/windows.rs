//! The Windows half against the real certificate stores and Schannel.
//!
//! The default tests need no network: they read the stores (without changing
//! them) and run handshakes against local sockets that misbehave. The
//! `#[ignore]` tests reach public servers, and a successful one may make
//! Windows install a root in the machine's `AuthRoot` store (that is the
//! point): run them with `cargo test -- --ignored` on a machine where that
//! is acceptable.

#![cfg(windows)]

use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use tls_root_primer::{ErrorKind, Fingerprint, Outcome, Primer, TrustState, roots, trust_state};

/// `DigiCert Global Root G2`: Microsoft's own services chain to it, and every
/// Windows release ships it in the Root store.
const DIGICERT_GLOBAL_ROOT_G2: &str =
    "cb3ccbb76031e5e0138f8dd39a23f9de47ffc35e43c1144cea27d46a5ab1cb5f";

fn shipped_root() -> Fingerprint {
    DIGICERT_GLOBAL_ROOT_G2
        .parse()
        .expect("a valid fingerprint")
}

/// A fingerprint no certificate has.
fn no_such_root() -> Fingerprint {
    Fingerprint::from_bytes([0x5a; 32])
}

/// Every test here that binds or frees a local port holds this lock: tests
/// run in parallel, and Windows hands a just-freed ephemeral port to the next
/// listener (its ports go nearly in sequence). A test that needs a port to
/// stay free must not share the process with tests binding new ones; another
/// process can still take it, so the refusal test retries on a fresh port.
static PORTS: Mutex<()> = Mutex::new(());

fn ports() -> MutexGuard<'static, ()> {
    PORTS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A port where nothing listens (bound, then released). Hold [`ports`].
fn dead_port() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    listener.local_addr().expect("address").port()
}

/// A server that accepts connections and never says a word.
fn silent_server() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let address = listener.local_addr().expect("address");
    (listener, address)
}

/// A server that reads the `ClientHello` and hangs up.
fn rude_server() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let address = listener.local_addr().expect("address");
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let _ = stream.read(&mut [0_u8; 4096]);
            drop(stream);
        }
    });
    address
}

fn quick() -> Primer {
    Primer::new()
        .connect_timeout(Duration::from_secs(2))
        .io_timeout(Duration::from_millis(500))
        .total_timeout(Duration::from_secs(3))
}

#[test]
fn a_shipped_root_is_trusted() {
    assert_eq!(
        trust_state(&shipped_root()).expect("the stores read"),
        TrustState::Trusted
    );
}

#[test]
fn an_unknown_root_is_not_trusted() {
    assert_eq!(
        trust_state(&no_such_root()).expect("the stores read"),
        TrustState::NotTrusted
    );
}

#[test]
fn a_trusted_root_skips_priming_without_connecting() {
    let _ports = ports();
    // The endpoint is dead: reaching it would fail, so `AlreadyTrusted`
    // proves no connection was attempted.
    let outcome = quick()
        .skip_if_trusted(no_such_root())
        .skip_if_trusted(shipped_root())
        .prime("127.0.0.1", dead_port())
        .expect("skipped");
    assert_eq!(outcome, Outcome::AlreadyTrusted);
}

#[test]
fn an_untrusted_root_primes() {
    let _ports = ports();
    // A freed port another process took meanwhile answers the connect (the
    // handshake then fails or times out): try another. Asserted on a port
    // nothing listened on.
    for _ in 0..5 {
        let error = quick()
            .skip_if_trusted(no_such_root())
            .prime("127.0.0.1", dead_port())
            .expect_err("nothing listens");
        if error.kind() == ErrorKind::Connect {
            assert!(
                error.to_string().starts_with("connecting to 127.0.0.1:"),
                "{error}"
            );
            return;
        }
    }
    panic!("five freed ports in a row were taken by other listeners before the connect");
}

#[test]
fn a_silent_server_is_bounded_by_the_io_timeout() {
    let _ports = ports();
    let (_listener, address) = silent_server();
    let started = Instant::now();
    let error = quick()
        .prime("127.0.0.1", address.port())
        .expect_err("no handshake");
    assert!(
        matches!(error.kind(), ErrorKind::Handshake | ErrorKind::TimedOut),
        "{error}"
    );
    assert_eq!(error.address(), Some(address));
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn a_server_that_hangs_up_is_a_handshake_error() {
    let _ports = ports();
    let address = rude_server();
    // The literal address (not `localhost`, whose `::1` nothing listens on):
    // the one attempt reaches the server, which hangs up mid-handshake.
    let error = Primer::new()
        .total_timeout(Duration::from_secs(10))
        .prime("127.0.0.1", address.port())
        .expect_err("no handshake");
    assert_eq!(error.kind(), ErrorKind::Handshake, "{error}");
    assert_eq!(error.address(), Some(address));
}

#[test]
fn the_total_timeout_holds_over_every_address() {
    let _ports = ports();
    let (_listener, address) = silent_server();
    let started = Instant::now();
    let error = Primer::new()
        .io_timeout(Duration::from_secs(30))
        .total_timeout(Duration::from_secs(1))
        .prime("127.0.0.1", address.port())
        .expect_err("no handshake");
    assert_eq!(error.kind(), ErrorKind::TimedOut, "{error}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn an_unknown_name_does_not_resolve() {
    let error = quick()
        .prime("tls-root-primer.invalid", 443)
        .expect_err("does not resolve");
    assert!(
        matches!(error.kind(), ErrorKind::Resolve | ErrorKind::TimedOut),
        "{error}"
    );
}

#[test]
fn a_caller_stream_is_primed_over_and_bounded_by_its_own_limits() {
    let _ports = ports();
    let (_listener, address) = silent_server();
    let stream = TcpStream::connect(address).expect("connects");
    stream
        .set_read_timeout(Some(Duration::from_millis(300)))
        .expect("limit");
    let started = Instant::now();
    let error = Primer::new()
        .prime_stream("example.com", stream)
        .expect_err("no handshake");
    assert!(
        matches!(error.kind(), ErrorKind::Handshake | ErrorKind::TimedOut),
        "{error}"
    );
    assert!(error.to_string().contains("example.com"), "{error}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

/// Microsoft's own site chains to a root every Windows ships.
#[test]
#[ignore = "reaches www.microsoft.com"]
fn a_public_chain_is_accepted() {
    let outcome = Primer::new()
        .prime("www.microsoft.com", 443)
        .expect("a verdict");
    assert_eq!(outcome, Outcome::Accepted);
}

/// Let's Encrypt's own site: its chain reaches ISRG Root X1 (through the
/// cross-signed ISRG Root X2) or ISRG Root X2. On a machine without the root
/// (and with automatic root update on), this installs one of them.
#[test]
#[ignore = "reaches letsencrypt.org; may install ISRG Root X1 or X2"]
fn a_lets_encrypt_chain_is_accepted_and_an_isrg_root_then_trusted() {
    let outcome = Primer::new()
        .prime("letsencrypt.org", 443)
        .expect("a verdict");
    assert_eq!(outcome, Outcome::Accepted);
    let x1 = trust_state(&roots::ISRG_ROOT_X1).expect("the stores read");
    let x2 = trust_state(&roots::ISRG_ROOT_X2).expect("the stores read");
    assert!(
        x1 == TrustState::Trusted || x2 == TrustState::Trusted,
        "X1 {x1}, X2 {x2}"
    );
}

/// A root no Microsoft program distributes: automatic root update has
/// nothing to supply, and Windows says so.
#[test]
#[ignore = "reaches untrusted-root.badssl.com"]
fn a_root_windows_cannot_supply_is_an_untrusted_root() {
    let outcome = Primer::new()
        .prime("untrusted-root.badssl.com", 443)
        .expect("a verdict");
    assert_eq!(outcome, Outcome::UntrustedRoot { code: 0x800B_0109 });
}

/// An expired certificate: Windows' verdict is a rejection with its code,
/// not an error.
#[test]
#[ignore = "reaches expired.badssl.com; may install its root"]
fn an_expired_certificate_is_rejected_with_its_code() {
    let outcome = Primer::new()
        .prime("expired.badssl.com", 443)
        .expect("a verdict");
    assert_eq!(outcome, Outcome::Rejected { code: 0x800B_0101 });
}
