//! The network half that does not depend on Windows: bounded name
//! resolution, address ordering, connection attempts, and a stream wrapper
//! that holds every read and write to the run's deadline.
//!
//! Compiled on Windows (where it is used) and in every test build (where it
//! is tested on any operating system).

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::endpoint::Endpoint;
use crate::{Error, ErrorKind};

/// Resolve an endpoint's addresses before the deadline.
///
/// An IP literal needs no lookup. A name is resolved on a helper thread so
/// the deadline holds even when the system resolver hangs: when time runs
/// out the helper is left to finish on its own and its answer is dropped.
pub(crate) fn resolve(endpoint: &Endpoint, deadline: Instant) -> Result<Vec<SocketAddr>, Error> {
    let fail = |kind: ErrorKind, detail: &'static str| {
        Error::new(kind, detail).with_endpoint(endpoint.label())
    };
    if let Some(ip) = endpoint.ip {
        return Ok(vec![SocketAddr::new(ip, endpoint.port)]);
    }
    if remaining(deadline).is_zero() {
        return Err(fail(ErrorKind::TimedOut, "ran out of time resolving"));
    }
    let query = (endpoint.host.clone(), endpoint.port);
    let (sender, receiver) = mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("tls-root-primer-resolve".to_owned())
        .spawn(move || {
            // The receiver may be gone (the deadline passed): nothing to do.
            let _ = sender.send(query.to_socket_addrs().map(Iterator::collect::<Vec<_>>));
        });
    let answer = match spawned {
        Ok(_) => match receiver.recv_timeout(remaining(deadline)) {
            Ok(answer) => answer,
            Err(_) => return Err(fail(ErrorKind::TimedOut, "ran out of time resolving")),
        },
        // No thread to be had: resolve here (unbounded, but it still resolves).
        Err(_) => (endpoint.host.as_str(), endpoint.port)
            .to_socket_addrs()
            .map(Iterator::collect::<Vec<_>>),
    };
    match answer {
        Ok(addresses) if addresses.is_empty() => {
            Err(fail(ErrorKind::Resolve, "resolving found no address for"))
        }
        Ok(addresses) => Ok(order(addresses)),
        Err(error) => Err(fail(ErrorKind::Resolve, "resolving").with_source(error)),
    }
}

/// The order addresses are tried in: repeats removed, then the two families
/// interleaved, starting with the family of the resolver's first answer (the
/// resolver already sorted by the system's preference, RFC 6724). On a
/// dual-stack host whose IPv6 route is broken, an IPv4 address is then the
/// second attempt, not the last.
pub(crate) fn order(addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut seen = Vec::with_capacity(addresses.len());
    for address in addresses {
        if !seen.contains(&address) {
            seen.push(address);
        }
    }
    let Some(first) = seen.first().copied() else {
        return seen;
    };
    let (mut preferred, mut other): (Vec<_>, Vec<_>) = seen
        .into_iter()
        .partition(|address| address.is_ipv6() == first.is_ipv6());
    preferred.reverse();
    other.reverse();
    let mut ordered = Vec::with_capacity(preferred.len() + other.len());
    loop {
        match (preferred.pop(), other.pop()) {
            (None, None) => return ordered,
            (a, b) => ordered.extend(a.into_iter().chain(b)),
        }
    }
}

/// The run's deadline, `total` from now. A total too large for the clock
/// (`Duration::MAX`) is a year: far enough to mean "no limit" without
/// overflowing.
pub(crate) fn deadline_after(total: Duration) -> Instant {
    const YEAR: Duration = Duration::from_hours(365 * 24);
    let now = Instant::now();
    now.checked_add(total)
        .or_else(|| now.checked_add(YEAR))
        .unwrap_or(now)
}

/// The time left before `deadline` (zero once it passed).
pub(crate) fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

/// Connect to one address within `connect_timeout` and the deadline. When
/// the deadline is the nearer limit, a time-out is the deadline's
/// ([`timed_out`]) even if the socket's timer fired a tick early (Windows'
/// timers have a resolution of about 16 ms).
pub(crate) fn connect(
    address: SocketAddr,
    connect_timeout: Duration,
    deadline: Instant,
) -> io::Result<TcpStream> {
    let left = remaining(deadline);
    if left.is_zero() {
        return Err(timed_out());
    }
    let deadline_bound = left <= connect_timeout;
    match TcpStream::connect_timeout(&address, connect_timeout.min(left)) {
        Err(error) if deadline_bound && is_timeout(&error) => Err(timed_out()),
        result => result,
    }
}

/// What the run's deadline cut short (inside an [`io::Error`] of kind
/// [`io::ErrorKind::TimedOut`]).
#[derive(Debug)]
struct DeadlinePassed;

impl std::fmt::Display for DeadlinePassed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the priming deadline passed")
    }
}

impl std::error::Error for DeadlinePassed {}

/// The error a read, write or connect gets once the deadline passed, or
/// when the deadline was the limit that cut it short.
pub(crate) fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, DeadlinePassed)
}

/// Whether `error` is the run's deadline ([`timed_out`]).
pub(crate) fn is_deadline(error: &io::Error) -> bool {
    matches!(error.get_ref(), Some(inner) if inner.is::<DeadlinePassed>())
}

/// A socket time-out: `TimedOut` on Windows, `WouldBlock` on Unix.
fn is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

/// A stream whose time limits can be set before each operation.
pub(crate) trait Timeouts {
    /// Bound the next read or write to `limit` (never zero). `true` when the
    /// stream applies it, `false` when its limits are not this crate's.
    fn limit(&self, limit: Duration) -> io::Result<bool>;
}

impl Timeouts for TcpStream {
    fn limit(&self, limit: Duration) -> io::Result<bool> {
        self.set_read_timeout(Some(limit))?;
        self.set_write_timeout(Some(limit))?;
        Ok(true)
    }
}

/// A caller's stream: its time limits are the caller's to set.
pub(crate) struct CallerStream<S>(pub(crate) S);

impl<S> Timeouts for CallerStream<S> {
    fn limit(&self, _limit: Duration) -> io::Result<bool> {
        Ok(false)
    }
}

impl<S: Read> Read for CallerStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl<S: Write> Write for CallerStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// A stream held to a deadline: before every read and write the deadline is
/// checked (an operation after it fails with [`io::ErrorKind::TimedOut`]) and
/// the stream's own limit is set to the smaller of the I/O timeout and the
/// time left. With a [`TcpStream`] no single operation outlives the deadline;
/// with a caller's stream, the caller's own limits bound the operation that
/// is running when the deadline passes. When the deadline is the limit set
/// on an operation, its time-out is reported as the deadline's
/// ([`timed_out`]), even if the socket's timer fired a tick early.
pub(crate) struct Bounded<S> {
    inner: S,
    deadline: Instant,
    io_timeout: Duration,
}

impl<S: Timeouts> Bounded<S> {
    pub(crate) const fn new(inner: S, deadline: Instant, io_timeout: Duration) -> Self {
        Self {
            inner,
            deadline,
            io_timeout,
        }
    }

    /// Check the deadline and set the next operation's limit; `true` when
    /// that limit is the deadline (it is nearer than the I/O timeout, and the
    /// stream applies limits).
    fn arm(&self) -> io::Result<bool> {
        let left = remaining(self.deadline);
        if left.is_zero() {
            return Err(timed_out());
        }
        let applied = self.inner.limit(self.io_timeout.min(left))?;
        Ok(applied && left <= self.io_timeout)
    }
}

/// An operation's result, its time-out reported as the deadline's when the
/// deadline was its limit.
fn settle<T>(deadline_bound: bool, result: io::Result<T>) -> io::Result<T> {
    match result {
        Err(error) if deadline_bound && is_timeout(&error) => Err(timed_out()),
        result => result,
    }
}

impl<S: Timeouts + Read> Read for Bounded<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let bound = self.arm()?;
        settle(bound, self.inner.read(buf))
    }
}

impl<S: Timeouts + Write> Write for Bounded<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let bound = self.arm()?;
        settle(bound, self.inner.write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        let bound = self.arm()?;
        settle(bound, self.inner.flush())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};
    use std::sync::{Mutex, MutexGuard, PoisonError};

    fn v4(last: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)), 443)
    }

    fn v6(last: u16) -> SocketAddr {
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last)),
            443,
        )
    }

    #[test]
    fn ip_literals_need_no_resolution() {
        let endpoint = Endpoint::parse("192.0.2.1", 8443).expect("v4");
        assert_eq!(endpoint.ip, Some("192.0.2.1".parse().expect("ip")));
        let endpoint = Endpoint::parse("2001:DB8::0:1", 443).expect("bare v6");
        assert_eq!(endpoint.host, "2001:db8::1");
        let endpoint = Endpoint::parse("[2001:DB8::1]", 443).expect("v6");
        assert_eq!(endpoint.host, "2001:db8::1");
        assert_eq!(endpoint.label(), "[2001:db8::1]:443");
        let addresses = resolve(&endpoint, Instant::now()).expect("literal");
        assert_eq!(addresses, vec![v6(1)]);
    }

    #[test]
    fn families_interleave_starting_with_the_first_answer() {
        assert_eq!(
            order(vec![v6(1), v6(2), v6(3), v4(1), v4(2)]),
            vec![v6(1), v4(1), v6(2), v4(2), v6(3)]
        );
        assert_eq!(
            order(vec![v4(1), v6(1), v6(2), v4(2)]),
            vec![v4(1), v6(1), v4(2), v6(2)]
        );
        assert_eq!(order(vec![v4(1), v4(2)]), vec![v4(1), v4(2)]);
        assert_eq!(order(Vec::new()), Vec::<SocketAddr>::new());
    }

    #[test]
    fn repeated_addresses_are_tried_once() {
        assert_eq!(
            order(vec![v4(1), v4(1), v6(1), v4(1), v6(1)]),
            vec![v4(1), v6(1)]
        );
    }

    #[test]
    fn a_passed_deadline_stops_resolution_and_connection() {
        let past = Instant::now();
        let endpoint = Endpoint::parse("localhost", 443).expect("valid");
        let error = resolve(&endpoint, past).expect_err("no time");
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        assert_eq!(error.endpoint(), Some("localhost:443"));
        let error = connect(v4(1), Duration::from_secs(5), past).expect_err("no time");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn a_huge_total_timeout_does_not_overflow() {
        let deadline = deadline_after(Duration::MAX);
        assert!(remaining(deadline) > Duration::from_hours(24));
        let deadline = deadline_after(Duration::from_secs(20));
        assert!(remaining(deadline) <= Duration::from_secs(20));
    }

    #[test]
    fn localhost_resolves() {
        let endpoint = Endpoint::parse("localhost", 443).expect("valid");
        let addresses = resolve(&endpoint, Instant::now() + Duration::from_secs(10))
            .expect("localhost resolves");
        assert!(
            addresses
                .iter()
                .all(|a| a.ip().is_loopback() && a.port() == 443)
        );
    }

    #[test]
    fn an_unknown_name_is_a_resolve_error() {
        // `.invalid` never resolves (RFC 6761).
        let endpoint = Endpoint::parse("tls-root-primer.invalid", 443).expect("valid");
        let error = resolve(&endpoint, Instant::now() + Duration::from_secs(30))
            .expect_err("does not resolve");
        assert!(
            matches!(error.kind(), ErrorKind::Resolve | ErrorKind::TimedOut),
            "{error}"
        );
    }

    /// Every test here that binds a local port holds this lock. The tests of
    /// one binary run in parallel, and an operating system hands a port just
    /// freed to the next listener (Windows' ephemeral ports go nearly in
    /// sequence): a test that relies on a freed port staying free must not
    /// share the process with tests binding new ones. Other processes can
    /// still take a freed port: the refused-connection test retries then.
    static PORTS: Mutex<()> = Mutex::new(());

    fn ports() -> MutexGuard<'static, ()> {
        PORTS.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A local server that accepts and then says nothing. Hold [`ports`].
    fn silent_server() -> (TcpListener, SocketAddr) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let address = listener.local_addr().expect("address");
        (listener, address)
    }

    #[test]
    fn a_silent_peer_times_out_at_the_io_timeout() {
        let _ports = ports();
        let (_listener, address) = silent_server();
        let stream = connect(
            address,
            Duration::from_secs(5),
            Instant::now() + Duration::from_secs(30),
        )
        .expect("connects (the backlog accepts)");
        let mut bounded = Bounded::new(
            stream,
            Instant::now() + Duration::from_secs(30),
            Duration::from_millis(200),
        );
        let started = Instant::now();
        let error = bounded.read(&mut [0_u8; 8]).expect_err("nothing arrives");
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ),
            "{error:?}"
        );
        // The I/O timeout, not the deadline, cut it short.
        assert!(!is_deadline(&error), "{error:?}");
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_silent_peer_times_out_at_the_deadline_when_it_comes_first() {
        let _ports = ports();
        let (_listener, address) = silent_server();
        let deadline = Instant::now() + Duration::from_millis(300);
        let stream = connect(address, Duration::from_secs(5), deadline).expect("connects");
        let mut bounded = Bounded::new(stream, deadline, Duration::from_secs(60));
        let started = Instant::now();
        // The deadline was the read's limit: its time-out is the deadline's,
        // even when the socket's timer fires a tick early.
        let error = bounded.read(&mut [0_u8; 8]).expect_err("nothing arrives");
        assert!(is_deadline(&error), "{error:?}");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(10));
        // A socket's own timer may fire a tick before the deadline (Windows'
        // timers have a ~16 ms resolution): wait the deadline out, then
        // nothing more is attempted.
        while !remaining(deadline).is_zero() {
            std::thread::sleep(remaining(deadline));
        }
        let error = bounded.write(b"x").expect_err("deadline passed");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let error = bounded.flush().expect_err("deadline passed");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn a_caller_stream_passes_data_through_until_the_deadline() {
        let mut bounded = Bounded::new(
            CallerStream(io::Cursor::new(b"hello".to_vec())),
            Instant::now() + Duration::from_secs(30),
            Duration::from_secs(1),
        );
        let mut buf = [0_u8; 5];
        bounded.read_exact(&mut buf).expect("reads");
        assert_eq!(&buf, b"hello");
        bounded.write_all(b"!").expect("writes");
        bounded.flush().expect("flushes");

        let mut late = Bounded::new(
            CallerStream(io::Cursor::new(b"hello".to_vec())),
            Instant::now(),
            Duration::from_secs(1),
        );
        let error = late.read(&mut buf).expect_err("deadline passed");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn a_refused_connection_is_an_io_error() {
        let _ports = ports();
        // A freed port may be taken by another process's listener before the
        // connect: then the connect succeeds (to that listener) and another
        // freed port is tried. Refusal is asserted on a port nothing listened
        // on at the moment of the connect.
        for _ in 0..5 {
            let (listener, address) = silent_server();
            drop(listener);
            match connect(
                address,
                Duration::from_secs(5),
                Instant::now() + Duration::from_secs(30),
            ) {
                Ok(_someone_elses) => {}
                Err(error) => {
                    assert_ne!(error.kind(), io::ErrorKind::TimedOut, "{error:?}");
                    assert!(!is_deadline(&error), "{error:?}");
                    return;
                }
            }
        }
        panic!("five freed ports in a row were taken by other listeners before the connect");
    }

    #[test]
    fn only_a_time_out_the_deadline_bounded_is_the_deadlines() {
        let would_block = || Err::<(), _>(io::Error::from(io::ErrorKind::WouldBlock));
        let timed = || Err::<(), _>(io::Error::from(io::ErrorKind::TimedOut));
        let refused = || Err::<(), _>(io::Error::from(io::ErrorKind::ConnectionRefused));
        assert!(is_deadline(
            &settle(true, would_block()).expect_err("bound")
        ));
        assert!(is_deadline(&settle(true, timed()).expect_err("bound")));
        assert!(!is_deadline(
            &settle(false, timed()).expect_err("not bound")
        ));
        assert_eq!(
            settle(true, refused()).expect_err("not a time-out").kind(),
            io::ErrorKind::ConnectionRefused
        );
        assert!(settle(true, Ok::<_, io::Error>(())).is_ok());
        assert!(is_deadline(&timed_out()));
        assert!(!is_deadline(&io::Error::from(io::ErrorKind::TimedOut)));
    }
}
