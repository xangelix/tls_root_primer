#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

mod endpoint;
mod error;
mod fingerprint;
mod outcome;

#[cfg(any(windows, test))]
mod net;
#[cfg(any(windows, test))]
mod run;
#[cfg(windows)]
mod windows;

use std::io::{Read, Write};
use std::time::Duration;

pub use error::{Error, ErrorKind};
pub use fingerprint::{Fingerprint, ParseFingerprintError, ParseFingerprintErrorKind};
pub use outcome::{Outcome, TrustState};

/// The SHA-256 fingerprints of a few widely used roots that a fresh Windows
/// installation may not hold until its automatic root update fetches them.
///
/// Check a value against its CA's own publication before you rely on it; the
/// sources are named on each constant. These are conveniences for
/// [`Primer::skip_if_trusted`], not trust anchors: nothing in this crate
/// trusts a certificate.
pub mod roots {
    use crate::Fingerprint;

    /// ISRG Root X1 (Let's Encrypt's RSA root, valid 2015-06-04 to
    /// 2035-06-04): SHA-256
    /// `96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6`.
    /// Source: <https://letsencrypt.org/certificates/>.
    pub const ISRG_ROOT_X1: Fingerprint = Fingerprint::from_bytes([
        0x96, 0xbc, 0xec, 0x06, 0x26, 0x49, 0x76, 0xf3, 0x74, 0x60, 0x77, 0x9a, 0xcf, 0x28, 0xc5,
        0xa7, 0xcf, 0xe8, 0xa3, 0xc0, 0xaa, 0xe1, 0x1a, 0x8f, 0xfc, 0xee, 0x05, 0xc0, 0xbd, 0xdf,
        0x08, 0xc6,
    ]);

    /// ISRG Root X2 (Let's Encrypt's ECDSA root, valid 2020-09-04 to
    /// 2040-09-17): SHA-256
    /// `69729b8e15a86efc177a57afb7171dfc64add28c2fca8cf1507e34453ccb1470`.
    /// Source: <https://letsencrypt.org/certificates/>.
    pub const ISRG_ROOT_X2: Fingerprint = Fingerprint::from_bytes([
        0x69, 0x72, 0x9b, 0x8e, 0x15, 0xa8, 0x6e, 0xfc, 0x17, 0x7a, 0x57, 0xaf, 0xb7, 0x17, 0x1d,
        0xfc, 0x64, 0xad, 0xd2, 0x8c, 0x2f, 0xca, 0x8c, 0xf1, 0x50, 0x7e, 0x34, 0x45, 0x3c, 0xcb,
        0x14, 0x70,
    ]);
}

/// A priming run's settings: its time limits and the optional trust
/// pre-check. Build one, then call [`prime`](Primer::prime),
/// [`prime_any`](Primer::prime_any) or [`prime_stream`](Primer::prime_stream).
///
/// Every method blocks the calling thread until Windows gives a verdict, the
/// attempts fail, or the total time runs out. From async code, run it on a
/// blocking thread (for example `tokio::task::spawn_blocking`).
#[derive(Clone, Debug)]
#[must_use]
pub struct Primer {
    connect_timeout: Duration,
    io_timeout: Duration,
    total_timeout: Duration,
    skip_if_trusted: Vec<Fingerprint>,
}

impl Default for Primer {
    fn default() -> Self {
        Self::new()
    }
}

impl Primer {
    /// The default limit on one TCP connection attempt: 5 seconds.
    pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
    /// The default limit on one read or write: 10 seconds.
    pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(10);
    /// The default limit on the whole run: 20 seconds.
    pub const DEFAULT_TOTAL_TIMEOUT: Duration = Duration::from_secs(20);

    /// A primer with the default time limits and no pre-check.
    pub const fn new() -> Self {
        Self {
            connect_timeout: Self::DEFAULT_CONNECT_TIMEOUT,
            io_timeout: Self::DEFAULT_IO_TIMEOUT,
            total_timeout: Self::DEFAULT_TOTAL_TIMEOUT,
            skip_if_trusted: Vec::new(),
        }
    }

    /// The limit on one TCP connection attempt (never more than the time
    /// left in the run). Zero is refused when the run starts.
    pub const fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// The limit on one read or write during the handshake (never more than
    /// the time left in the run). Zero is refused when the run starts.
    pub const fn io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }

    /// The limit on the whole run: name resolution, every connection
    /// attempt and handshake. Zero is refused when the run starts.
    ///
    /// One step is not under this limit: Windows' chain building, which runs
    /// inside the handshake and fetches the root. It is Windows' own call
    /// and cannot be interrupted; its downloads are bounded by Windows' own
    /// retrieval timeouts, which Group Policy can change. A verdict reached
    /// after the deadline is still reported.
    pub const fn total_timeout(mut self, timeout: Duration) -> Self {
        self.total_timeout = timeout;
        self
    }

    /// Before connecting, read the certificate stores for this root (by its
    /// SHA-256 fingerprint; call again to list alternatives).
    ///
    /// - Any listed root [`Trusted`](TrustState::Trusted): no connection,
    ///   [`Outcome::AlreadyTrusted`].
    /// - Every listed root [`Distrusted`](TrustState::Distrusted) (a
    ///   Disallowed store holds it, which wins over every trusted store): no
    ///   connection, [`Outcome::Distrusted`].
    /// - Otherwise the run primes.
    ///
    /// Without a listed root the run always primes.
    pub fn skip_if_trusted(mut self, root: Fingerprint) -> Self {
        if !self.skip_if_trusted.contains(&root) {
            self.skip_if_trusted.push(root);
        }
        self
    }

    /// Prime through one server: connect to `host` on `port`, let Windows'
    /// chain building judge the server's chain, and report its verdict.
    ///
    /// `host` is the name the server's certificate carries (it is sent as
    /// SNI and checked by Windows); an IP literal is accepted (an IPv6 one
    /// with or without brackets). Give your own server, the one whose chain
    /// failed: that is the chain whose root Windows must fetch.
    ///
    /// On other operating systems the input is checked and
    /// [`Outcome::Unsupported`] returned: no store is read and no connection
    /// is made.
    ///
    /// # Errors
    ///
    /// An [`Error`] when Windows never gave a verdict: see [`ErrorKind`].
    pub fn prime(&self, host: &str, port: u16) -> Result<Outcome, Error> {
        self.prime_any([(host, port)])
    }

    /// [`prime`](Primer::prime) over several endpoints, in order.
    ///
    /// Repeats are dropped (host names compare case-insensitively, a trailing
    /// dot ignored). The run stops at the first endpoint whose chain Windows
    /// accepts. Another verdict does not stop it, since another endpoint may
    /// chain to a root Windows can still supply; when no endpoint is accepted
    /// the first verdict is returned, and when none gave a verdict, the
    /// failure that got furthest.
    ///
    /// # Errors
    ///
    /// As [`prime`](Primer::prime); [`ErrorKind::InvalidInput`] for an empty
    /// list or any malformed endpoint (checked before anything is attempted).
    pub fn prime_any<'a>(
        &self,
        endpoints: impl IntoIterator<Item = (&'a str, u16)>,
    ) -> Result<Outcome, Error> {
        self.check()?;
        let endpoints = endpoint::unique_endpoints(endpoints)?;
        #[cfg(windows)]
        {
            windows::prime_endpoints(self, &endpoints)
        }
        #[cfg(not(windows))]
        {
            drop(endpoints);
            Ok(Outcome::Unsupported)
        }
    }

    /// Prime over a connection the caller already opened to the server, for
    /// a caller that reaches it through a proxy (an HTTP `CONNECT` tunnel, a
    /// SOCKS proxy). `server_name` is the name the server's certificate
    /// carries; the handshake runs over `stream` and nothing else is sent.
    /// The stream is consumed and closed.
    ///
    /// The total timeout holds between reads and writes, but this crate
    /// cannot interrupt a read or write on a stream it did not open: set the
    /// stream's own limits first (for a `TcpStream`, `set_read_timeout` and
    /// `set_write_timeout`). The connect timeout does not apply.
    ///
    /// On other operating systems the name is checked, the stream dropped
    /// unused and [`Outcome::Unsupported`] returned.
    ///
    /// # Errors
    ///
    /// As [`prime`](Primer::prime), without the resolve and connect kinds.
    pub fn prime_stream<S: Read + Write>(
        &self,
        server_name: &str,
        stream: S,
    ) -> Result<Outcome, Error> {
        self.check()?;
        let server_name = endpoint::check_server_name(server_name)?;
        #[cfg(windows)]
        {
            windows::prime_stream(self, &server_name, stream)
        }
        #[cfg(not(windows))]
        {
            drop((server_name, stream));
            Ok(Outcome::Unsupported)
        }
    }

    fn check(&self) -> Result<(), Error> {
        for (name, value) in [
            ("connect", self.connect_timeout),
            ("I/O", self.io_timeout),
            ("total", self.total_timeout),
        ] {
            if value.is_zero() {
                return Err(Error::invalid_input(format!("the {name} timeout is zero")));
            }
        }
        Ok(())
    }
}

/// Whether Windows trusts the root with this SHA-256 fingerprint, read from
/// the certificate stores without changing them (see [`TrustState`]).
///
/// On other operating systems: [`TrustState::Unsupported`].
///
/// # Errors
///
/// [`ErrorKind::CertStore`] when a store cannot be opened or read.
pub fn trust_state(root: &Fingerprint) -> Result<TrustState, Error> {
    #[cfg(windows)]
    {
        windows::trust_state(root)
    }
    #[cfg(not(windows))]
    {
        let _ = root;
        Ok(TrustState::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_root_constants_match_their_published_hex() {
        assert_eq!(
            roots::ISRG_ROOT_X1.to_string(),
            "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6"
        );
        assert_eq!(
            roots::ISRG_ROOT_X2.to_string(),
            "69729b8e15a86efc177a57afb7171dfc64add28c2fca8cf1507e34453ccb1470"
        );
    }

    #[test]
    fn zero_timeouts_are_refused_before_anything_is_attempted() {
        for primer in [
            Primer::new().connect_timeout(Duration::ZERO),
            Primer::new().io_timeout(Duration::ZERO),
            Primer::new().total_timeout(Duration::ZERO),
        ] {
            let error = primer.prime("example.com", 443).expect_err("zero timeout");
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
            assert!(error.to_string().contains("timeout is zero"), "{error}");
        }
    }

    #[test]
    fn malformed_input_is_refused_on_every_platform() {
        let primer = Primer::new();
        for (host, port) in [("", 443), ("example.com", 0), ("bad host", 443)] {
            let error = primer.prime(host, port).expect_err(host);
            assert_eq!(error.kind(), ErrorKind::InvalidInput, "{host:?}:{port}");
        }
        let error = primer
            .prime_any(std::iter::empty())
            .expect_err("empty list");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        let error = primer
            .prime_stream("", std::io::Cursor::new(Vec::new()))
            .expect_err("empty name");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn listed_roots_are_kept_once() {
        let primer = Primer::new()
            .skip_if_trusted(roots::ISRG_ROOT_X1)
            .skip_if_trusted(roots::ISRG_ROOT_X2)
            .skip_if_trusted(roots::ISRG_ROOT_X1);
        assert_eq!(
            primer.skip_if_trusted,
            [roots::ISRG_ROOT_X1, roots::ISRG_ROOT_X2]
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn elsewhere_nothing_is_done() {
        let primer = Primer::new().skip_if_trusted(roots::ISRG_ROOT_X1);
        let outcome = primer.prime("example.com", 443).expect("no-op");
        assert_eq!(outcome, Outcome::Unsupported);
        let outcome = primer
            .prime_any([("a.example", 443), ("b.example", 8443)])
            .expect("no-op");
        assert_eq!(outcome, Outcome::Unsupported);
        let outcome = primer
            .prime_stream("example.com", std::io::Cursor::new(Vec::new()))
            .expect("no-op");
        assert_eq!(outcome, Outcome::Unsupported);
        let state = trust_state(&roots::ISRG_ROOT_X1).expect("no-op");
        assert_eq!(state, TrustState::Unsupported);
    }

    #[test]
    fn the_defaults_are_the_documented_ones() {
        let primer = Primer::default();
        assert_eq!(primer.connect_timeout, Duration::from_secs(5));
        assert_eq!(primer.io_timeout, Duration::from_secs(10));
        assert_eq!(primer.total_timeout, Duration::from_secs(20));
        assert_eq!(primer.skip_if_trusted, Vec::<Fingerprint>::new());
    }
}
