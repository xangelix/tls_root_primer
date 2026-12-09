//! The Windows half: the certificate stores, read without changing them, and
//! the Schannel handshake whose chain building lets Windows fetch a root.

use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use schannel::cert_context::{CertContext, HashAlgorithm, ValidUses};
use schannel::cert_store::{CertStore, CertStoreBuilder};
use schannel::schannel_cred::{Direction, SchannelCred};
use schannel::tls_stream::{self, HandshakeError};

use crate::endpoint::Endpoint;
use crate::net::{self, Bounded, CallerStream};
use crate::run::{self, Attempt};
use crate::{Error, ErrorKind, Fingerprint, Outcome, Primer, TrustState};

/// The extended key usage a root must allow to anchor a TLS server's chain.
const SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";
/// `ERROR_FILE_NOT_FOUND`: a system store that does not exist (opened read
/// only, it is not created), which holds nothing.
const ERROR_FILE_NOT_FOUND: i32 = 2;

#[derive(Clone, Copy)]
enum Location {
    LocalMachine,
    CurrentUser,
}

impl Location {
    const fn name(self) -> &'static str {
        match self {
            Self::LocalMachine => "local machine",
            Self::CurrentUser => "current user",
        }
    }
}

/// Open a system store read-only; `None` when it does not exist.
fn open(location: Location, store: &'static str) -> Result<Option<CertStore>, Error> {
    let mut builder = CertStoreBuilder::new();
    builder.read_only();
    let opened = match location {
        Location::LocalMachine => builder.open_local_machine(store),
        Location::CurrentUser => builder.open_current_user(store),
    };
    match opened {
        Ok(store) => Ok(Some(store)),
        Err(error) if error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) => Ok(None),
        Err(error) => Err(store_error(location, store, error)),
    }
}

fn store_error(location: Location, store: &str, error: io::Error) -> Error {
    Error::new(
        ErrorKind::CertStore,
        format!("reading the {} {store} certificate store", location.name()),
    )
    .with_source(error)
}

/// The certificates of `store` whose SHA-256 is `root`.
fn matching(
    store: &CertStore,
    root: &Fingerprint,
    location: Location,
    name: &str,
) -> Result<Vec<CertContext>, Error> {
    let mut found = Vec::new();
    for cert in store.certs() {
        let digest = cert
            .fingerprint(HashAlgorithm::sha256())
            .map_err(|error| store_error(location, name, error))?;
        if digest.as_slice() == root.as_bytes() {
            found.push(cert);
        }
    }
    Ok(found)
}

/// Whether a root certificate can anchor a server's chain: allowed for server
/// authentication (or for every use) and inside its validity period, the
/// filter `rustls-native-certs` applies to the same store.
fn anchors_servers(cert: &CertContext) -> io::Result<bool> {
    let usable = match cert.valid_uses()? {
        ValidUses::All => true,
        ValidUses::Oids(oids) => oids.iter().any(|oid| oid == SERVER_AUTH),
    };
    Ok(usable && cert.is_time_valid()?)
}

pub(crate) fn trust_state(root: &Fingerprint) -> Result<TrustState, Error> {
    // Disallowed wins, as in Windows' own chain building: a certificate there
    // is distrusted whatever else holds it.
    for location in [Location::LocalMachine, Location::CurrentUser] {
        if let Some(store) = open(location, "Disallowed")?
            && !matching(&store, root, location, "Disallowed")?.is_empty()
        {
            return Ok(TrustState::Distrusted);
        }
    }
    // The current user's Root view: the user's own roots plus the machine's
    // Root and AuthRoot stores and the roots Group Policy deploys. It is the
    // store rustls-native-certs loads.
    let location = Location::CurrentUser;
    let Some(store) = open(location, "Root")? else {
        return Ok(TrustState::NotTrusted);
    };
    for cert in matching(&store, root, location, "Root")? {
        if anchors_servers(&cert).map_err(|error| store_error(location, "Root", error))? {
            return Ok(TrustState::Trusted);
        }
    }
    Ok(TrustState::NotTrusted)
}

/// Client credentials for the priming handshakes: Schannel's defaults (the
/// protocol versions and suites this machine's policy enables), no client
/// certificate.
fn credentials() -> Result<SchannelCred, Error> {
    SchannelCred::builder()
        .acquire(Direction::Outbound)
        .map_err(|error| {
            Error::new(
                ErrorKind::Credentials,
                "acquiring Schannel client credentials",
            )
            .with_source(error)
        })
}

/// One Schannel handshake with `server_name` over `stream`.
///
/// The handshake's own chain building (`CertGetCertificateChain`, which
/// fetches a missing root when automatic root update is on) and Windows'
/// SSL policy check give the verdict; it is recorded, then handed back to
/// Schannel unchanged, so a rejected chain ends the handshake as Windows
/// decided. An accepted handshake is closed at once (`close_notify`):
/// nothing is sent over it.
fn handshake<S: Read + Write>(
    credentials: &SchannelCred,
    server_name: &str,
    stream: S,
    deadline: Instant,
) -> Attempt {
    let verdict: Arc<Mutex<Option<u32>>> = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&verdict);
    let mut builder = tls_stream::Builder::new();
    builder.domain(server_name);
    builder.verify_callback(move |validation| {
        let result = validation.result();
        let code = match &result {
            Ok(()) => 0,
            // A chain-policy error is an HRESULT (0x800B…): its bits as
            // Windows wrote them.
            Err(error) => error
                .raw_os_error()
                .map_or(u32::MAX, |code| u32::from_ne_bytes(code.to_ne_bytes())),
        };
        if let Ok(mut slot) = seen.lock() {
            *slot = Some(code);
        }
        result
    });
    let handshake = builder.connect(credentials.clone(), stream);
    let recorded = verdict.lock().ok().and_then(|slot| *slot);
    match (handshake, recorded) {
        (Ok(mut tls), Some(code)) => {
            // Close politely; the server may already be gone, which changes
            // nothing.
            let _ = tls.shutdown();
            let _ = tls.flush();
            Attempt::Verdict(Outcome::from_verdict(code))
        }
        // A finished handshake always passed through the callback; without a
        // recorded verdict nothing can be said about the chain.
        (Ok(_), None) => Attempt::Failed(Error::new(
            ErrorKind::Handshake,
            "the TLS handshake finished without a chain verdict with",
        )),
        // The verdict was reached: whatever ended the handshake afterwards
        // (Windows' own rejection, the server closing, the deadline) does
        // not change it.
        (Err(_), Some(code)) => Attempt::Verdict(Outcome::from_verdict(code)),
        (Err(HandshakeError::Failure(error)), None) => {
            let kind = if net::remaining(deadline).is_zero() || net::is_deadline(&error) {
                ErrorKind::TimedOut
            } else {
                ErrorKind::Handshake
            };
            Attempt::Failed(Error::new(kind, "the TLS handshake failed with").with_source(error))
        }
        (Err(HandshakeError::Interrupted(_)), None) => Attempt::Failed(Error::new(
            ErrorKind::Handshake,
            "the TLS handshake stopped mid-way (a non-blocking stream?) with",
        )),
    }
}

/// One attempt at one address: connect, then the handshake, both held to the
/// deadline.
fn attempt(
    primer: &Primer,
    credentials: &SchannelCred,
    endpoint: &Endpoint,
    address: SocketAddr,
    deadline: Instant,
) -> Attempt {
    let tcp = match net::connect(address, primer.connect_timeout, deadline) {
        Ok(tcp) => tcp,
        Err(error) => {
            let kind = if net::remaining(deadline).is_zero() || net::is_deadline(&error) {
                ErrorKind::TimedOut
            } else {
                ErrorKind::Connect
            };
            return Attempt::Failed(Error::new(kind, "connecting to").with_source(error));
        }
    };
    let _ = tcp.set_nodelay(true);
    handshake(
        credentials,
        &endpoint.host,
        Bounded::new(tcp, deadline, primer.io_timeout),
        deadline,
    )
}

pub(crate) fn prime_endpoints(primer: &Primer, endpoints: &[Endpoint]) -> Result<Outcome, Error> {
    let deadline = net::deadline_after(primer.total_timeout);
    if let Some(outcome) = run::precheck(&primer.skip_if_trusted, trust_state)? {
        return Ok(outcome);
    }
    let credentials = credentials()?;
    run::walk_endpoints(endpoints, deadline, |endpoint| {
        run::run_endpoint(endpoint, deadline, net::resolve, |address| {
            attempt(primer, &credentials, endpoint, address, deadline)
        })
    })
}

pub(crate) fn prime_stream<S: Read + Write>(
    primer: &Primer,
    server_name: &str,
    stream: S,
) -> Result<Outcome, Error> {
    let deadline = net::deadline_after(primer.total_timeout);
    if let Some(outcome) = run::precheck(&primer.skip_if_trusted, trust_state)? {
        return Ok(outcome);
    }
    let credentials = credentials()?;
    let stream = Bounded::new(CallerStream(stream), deadline, primer.io_timeout);
    match handshake(&credentials, server_name, stream, deadline) {
        Attempt::Verdict(outcome) => Ok(outcome),
        Attempt::Failed(error) => Err(error.with_endpoint(server_name.to_owned())),
    }
}
