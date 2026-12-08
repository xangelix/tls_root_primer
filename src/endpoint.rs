//! Endpoint checks and deduplication: the same rules on every operating
//! system, so a caller's mistake fails the same way everywhere.

#![cfg_attr(not(windows), allow(dead_code))]

use std::net::IpAddr;

use crate::Error;

/// The longest host name DNS allows (in its dotted text form).
const MAX_HOST_LEN: usize = 253;

/// A checked endpoint: the host as it goes into SNI and the resolver, and the
/// port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Endpoint {
    /// Lower case, without a trailing dot; an IPv6 literal without brackets.
    pub(crate) host: String,
    /// When the host is an IP literal, its address (no resolution needed).
    pub(crate) ip: Option<IpAddr>,
    pub(crate) port: u16,
}

impl Endpoint {
    /// Check one `(host, port)` the caller gave.
    pub(crate) fn parse(host: &str, port: u16) -> Result<Self, Error> {
        if port == 0 {
            return Err(Error::invalid_input("port 0 is not a server's port"));
        }
        let host = check_server_name(host)?;
        let ip = host.parse::<IpAddr>().ok();
        Ok(Self { host, ip, port })
    }

    /// `host:port`, with brackets around an IPv6 literal.
    pub(crate) fn label(&self) -> String {
        match self.ip {
            Some(IpAddr::V6(_)) => format!("[{}]:{}", self.host, self.port),
            _ => format!("{}:{}", self.host, self.port),
        }
    }
}

/// Check a server name (the name the certificate must carry, sent as SNI)
/// and normalize it: ASCII lower case, one trailing dot removed, brackets
/// removed from an IPv6 literal.
///
/// Refused: an empty name, whitespace or a control character anywhere (a NUL
/// would cut the name Windows checks short), a `/` or `@` (a URL or a user
/// name, not a host), a name longer than DNS allows, and an IPv6 literal in
/// brackets that does not parse. Non-ASCII names are refused too: pass the
/// IDNA (`xn--`) form.
pub(crate) fn check_server_name(name: &str) -> Result<String, Error> {
    if name.is_empty() {
        return Err(Error::invalid_input("the host name is empty"));
    }
    if let Some(inner) = name.strip_prefix('[').and_then(|n| n.strip_suffix(']')) {
        return match inner.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => Ok(ip.to_string()),
            Err(_) => Err(Error::invalid_input(format!(
                "{name:?} is not an IPv6 address in brackets"
            ))),
        };
    }
    if let Some(bad) = name
        .chars()
        .find(|c| !c.is_ascii() || c.is_ascii_whitespace() || c.is_ascii_control())
    {
        return Err(Error::invalid_input(format!(
            "the host name {name:?} contains {bad:?} (pass an ASCII host name; IDNA form for \
             international names)"
        )));
    }
    if let Ok(ip) = name.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    if name.contains(['/', '@', '[', ']', ':']) {
        return Err(Error::invalid_input(format!(
            "{name:?} is not a host name (give the host alone, without a scheme, path, user or \
             port)"
        )));
    }
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() || trimmed.ends_with('.') || trimmed.starts_with('.') {
        return Err(Error::invalid_input(format!(
            "the host name {name:?} has an empty label"
        )));
    }
    if trimmed.len() > MAX_HOST_LEN {
        return Err(Error::invalid_input(format!(
            "the host name is {} bytes long; DNS allows {MAX_HOST_LEN}",
            trimmed.len()
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// The endpoints the caller gave, checked, without repeats (the same host
/// and port, compared after normalization), in the caller's order.
pub(crate) fn unique_endpoints<'a>(
    endpoints: impl IntoIterator<Item = (&'a str, u16)>,
) -> Result<Vec<Endpoint>, Error> {
    let mut unique: Vec<Endpoint> = Vec::new();
    for (host, port) in endpoints {
        let endpoint = Endpoint::parse(host, port)?;
        if !unique.contains(&endpoint) {
            unique.push(endpoint);
        }
    }
    if unique.is_empty() {
        return Err(Error::invalid_input("no endpoint to prime"));
    }
    Ok(unique)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorKind;

    fn input_error(host: &str, port: u16) -> String {
        let error = Endpoint::parse(host, port).expect_err(host);
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{host:?}");
        error.to_string()
    }

    #[test]
    fn host_names_are_normalized() {
        let endpoint = Endpoint::parse("API.Example.COM.", 443).expect("valid");
        assert_eq!(endpoint.host, "api.example.com");
        assert_eq!(endpoint.ip, None);
        assert_eq!(endpoint.label(), "api.example.com:443");
    }

    #[test]
    fn malformed_hosts_and_ports_are_refused() {
        assert!(input_error("", 443).contains("empty"));
        assert!(input_error("example.com", 0).contains("port 0"));
        assert!(input_error(" example.com", 443).contains("' '"));
        assert!(input_error("example.com\0evil", 443).contains("'\\0'"));
        assert!(input_error("exa\tmple.com", 443).contains("'\\t'"));
        assert!(input_error("b\u{fc}cher.example", 443).contains("IDNA"));
        assert!(input_error("https://example.com", 443).contains("without a scheme"));
        assert!(input_error("user@example.com", 443).contains("not a host name"));
        assert!(input_error("[not-v6]", 443).contains("IPv6"));
        assert!(input_error("[::1", 443).contains("not a host name"));
        assert!(input_error("example.com:443", 443).contains("without a scheme"));
        assert!(input_error(".", 443).contains("empty label"));
        assert!(input_error("example..", 443).contains("empty label"));
        assert!(input_error(".example.com", 443).contains("empty label"));
        assert!(input_error(&"a".repeat(254), 443).contains("254 bytes"));
        assert!(Endpoint::parse(&"a".repeat(253), 443).is_ok());
    }

    #[test]
    fn endpoints_are_deduplicated_in_order() {
        let unique = unique_endpoints([
            ("b.example", 443),
            ("A.example.", 443),
            ("b.example", 443),
            ("a.example", 443),
            ("a.example", 8443),
        ])
        .expect("valid");
        let labels: Vec<_> = unique.iter().map(Endpoint::label).collect();
        assert_eq!(labels, ["b.example:443", "a.example:443", "a.example:8443"]);
    }

    #[test]
    fn no_endpoint_is_an_input_error() {
        let error = unique_endpoints(std::iter::empty()).expect_err("empty");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn one_bad_endpoint_refuses_the_list() {
        let error = unique_endpoints([("a.example", 443), ("", 443)]).expect_err("bad");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }
}
