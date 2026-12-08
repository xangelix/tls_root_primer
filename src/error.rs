//! The crate's error type.

use std::borrow::Cow;
use std::fmt;
use std::io;
use std::net::SocketAddr;

/// Why priming, or the trust pre-check, could not be carried out.
///
/// An [`Error`] means Windows never gave a verdict on the server's chain:
/// nothing was nudged. A verdict, good or bad, is an
/// [`Outcome`](crate::Outcome), not an error.
///
/// The message ([`Display`](fmt::Display)) is one line that names what was
/// being done, the endpoint and the underlying cause; the cause is also
/// [`source`](std::error::Error::source).
#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
    detail: Cow<'static, str>,
    endpoint: Option<String>,
    address: Option<SocketAddr>,
    source: Option<io::Error>,
}

/// The class of an [`Error`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The caller's input was refused: an empty or malformed host name, port
    /// 0, a zero timeout, or no endpoint at all. Nothing was attempted.
    InvalidInput,
    /// The host name did not resolve, or resolved to no address.
    Resolve,
    /// No TCP connection could be made to any of the host's addresses.
    Connect,
    /// A TLS handshake started but failed before Windows' chain building gave
    /// a verdict (the server closed the connection, spoke something else,
    /// refused every protocol version, …).
    Handshake,
    /// The total time ran out before Windows gave a verdict.
    TimedOut,
    /// Schannel refused to create client credentials.
    Credentials,
    /// A certificate store could not be read (the trust pre-check).
    CertStore,
}

impl Error {
    /// The class of the error.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The endpoint (`host:port`) the error concerns, when there is one.
    #[must_use]
    pub fn endpoint(&self) -> Option<&str> {
        self.endpoint.as_deref()
    }

    /// The socket address the error concerns, when there is one.
    #[must_use]
    pub const fn address(&self) -> Option<SocketAddr> {
        self.address
    }

    pub(crate) fn new(kind: ErrorKind, detail: impl Into<Cow<'static, str>>) -> Self {
        Self {
            kind,
            detail: detail.into(),
            endpoint: None,
            address: None,
            source: None,
        }
    }

    pub(crate) fn invalid_input(detail: impl Into<Cow<'static, str>>) -> Self {
        Self::new(ErrorKind::InvalidInput, detail)
    }

    #[cfg(any(windows, test))]
    pub(crate) fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = Some(endpoint.into());
        self
    }

    #[cfg(any(windows, test))]
    pub(crate) const fn with_address(mut self, address: SocketAddr) -> Self {
        self.address = Some(address);
        self
    }

    #[cfg(any(windows, test))]
    pub(crate) fn with_source(mut self, source: io::Error) -> Self {
        self.source = Some(source);
        self
    }

    /// The underlying I/O error, taking it out of the error.
    #[cfg(any(windows, test))]
    pub(crate) fn into_source(self) -> Option<io::Error> {
        self.source
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)?;
        match (&self.endpoint, self.address) {
            (Some(endpoint), Some(address)) => write!(f, " {endpoint} ({address})")?,
            (Some(endpoint), None) => write!(f, " {endpoint}")?,
            (None, Some(address)) => write!(f, " {address}")?,
            (None, None) => {}
        }
        if let Some(source) = &self.source {
            write!(f, ": {source}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|source| source as &(dyn std::error::Error + 'static))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;

    #[test]
    fn the_message_names_the_step_the_endpoint_the_address_and_the_cause() {
        let address: SocketAddr = "192.0.2.7:443".parse().expect("address");
        let error = Error::new(ErrorKind::Connect, "connecting to")
            .with_endpoint("api.example.com:443")
            .with_address(address)
            .with_source(io::Error::from(io::ErrorKind::ConnectionRefused));
        let message = error.to_string();
        assert!(
            message.starts_with("connecting to api.example.com:443 (192.0.2.7:443): "),
            "{message}"
        );
        assert_eq!(error.kind(), ErrorKind::Connect);
        assert_eq!(error.endpoint(), Some("api.example.com:443"));
        assert_eq!(error.address(), Some(address));
        let source = error.source().expect("a source");
        assert_eq!(
            source.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::ConnectionRefused)
        );
    }

    #[test]
    fn an_input_error_has_no_source() {
        let error = Error::invalid_input("the host name is empty");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), "the host name is empty");
        assert!(error.source().is_none());
        assert!(error.endpoint().is_none());
        assert!(error.address().is_none());
    }
}
