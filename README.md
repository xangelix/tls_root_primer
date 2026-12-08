# TLS Root Primer

[![Crates.io](https://img.shields.io/crates/v/tls_root_primer.svg)](https://crates.io/crates/tls_root_primer)
[![Docs.rs](https://docs.rs/tls_root_primer/badge.svg)](https://docs.rs/tls_root_primer)

Lets Windows' automatic root update install the root certificate a server's
chain needs, for TLS clients that read Windows' root list but verify chains
themselves (rustls with `rustls-native-certs`, a FIPS module, …).

## The problem

Windows ships with a small root store. When Windows' own chain building
(the `CryptoAPI` that Schannel, .NET and browsers use) meets a chain whose
root it does not hold, it downloads that root from Windows Update and adds it
to the machine's `AuthRoot` store, provided the root is in Microsoft's Trusted
Root Program and automatic root update is on. This is called Automatic Root
Certificates Update.

A client that only *reads* the root list and verifies the chain itself never
triggers that download. On a fresh machine it fails with `UnknownIssuer` for
any server whose root Windows has not fetched yet. A server with a Let's
Encrypt certificate is the common case: a fresh Windows 11 installation has
no ISRG Root X1 until something on the machine first needs it.

## What this crate does

It performs one TLS handshake with Schannel, Windows' own TLS stack, to the
server you name, normally your own server, the one whose chain just failed.
Schannel's chain building is Windows' chain building, so Windows fetches the
missing root if it is allowed to. The crate then reports Windows' verdict on
the chain and closes the connection. Your client reads its root list again
and verifies the chain with its own verifier.

- **It never installs a certificate.** It opens certificate stores read-only
  and writes nothing. Installing the root is Windows' decision and Windows'
  action, under Windows' policy.
- **It never trusts the handshake's result.** The priming connection is not
  your connection: it sends no application data, and its verdict (an
  `Outcome`) is information for your logs and error messages. Nothing in
  this crate tells your client to trust a server.
- **It does not get around policy.** When Group Policy turns automatic root
  update off ("Turn off Automatic Root Certificates Update", the
  `DisableRootAutoUpdate` policy), when the machine cannot reach Windows
  Update, or when the root is not one Microsoft distributes (a private CA),
  Windows installs nothing and the outcome is `Outcome::UntrustedRoot`. The
  remedy there is the administrator's: deploy the root to the machine's
  Trusted Root Certification Authorities, for example by Group Policy.
- **Its pre-check honors distrust; the handshake's verdict does not.** The
  optional pre-check reads the machine's and the user's Disallowed stores, and
  a root there counts as distrusted whatever else holds it; when every listed
  root is distrusted, no connection is made (`Outcome::Distrusted`). The
  priming handshake's verdict is not a distrust check. Windows' chain building
  routes around a distrusted root when it can, fetching another root to do so
  (with ISRG Root X1 distrusted, a Let's Encrypt chain was accepted through
  ISRG Root X2, which Windows installed). And Schannel's client validation
  does not check the root itself for distrust: with both ISRG roots
  distrusted, the verdict was still `Accepted` (observed on Windows 11,
  December 2026; `certutil -verify`, which does check the root, reported
  the distrust). A client that must honor the Disallowed stores reads them
  itself, as the pre-check does.

What happens on the machine:

- one TCP connection and TLS handshake to the endpoint you give;
- when Windows lacks the root and may fetch it: a download from Windows
  Update and a new certificate in the machine's `AuthRoot` store, made by
  Windows, machine-wide and lasting, as it would be after any Schannel or
  browser connection to the same server.

## Usage

```toml
[dependencies]
tls_root_primer = "0.2"
```

Prime lazily, when your own verifier reports an unknown issuer, at most once
per server and process, then read the root list again and retry once:

```rust,no_run
use std::time::Duration;
use tls_root_primer::{Outcome, Primer};

fn on_unknown_issuer(host: &str, port: u16) -> bool {
    // Blocks for at most about the total timeout. From async code, run it
    // on a blocking thread (tokio::task::spawn_blocking).
    match Primer::new()
        .total_timeout(Duration::from_secs(15))
        .prime(host, port)
    {
        // Windows' own chain building accepted the chain (and installed a
        // root if it needed one): re-read the roots and retry once. Your
        // verifier still decides.
        Ok(Outcome::Accepted) => true,
        // Windows reached no trusted root either: automatic root update is
        // off, Windows Update is unreachable, or the root is not
        // Microsoft's to supply. Tell the administrator what to deploy.
        Ok(outcome) => {
            eprintln!("{host}:{port}: {outcome}");
            false
        }
        // No verdict at all (no network, no handshake).
        Err(error) => {
            eprintln!("priming failed: {error}");
            false
        }
    }
}
```

### Behind a proxy

A client that reaches its server through a proxy opens the tunnel itself
(an HTTP `CONNECT`, SOCKS) and primes over it with `Primer::prime_stream`.
Set the stream's own read and write timeouts first: the crate cannot interrupt
an operation on a stream it did not open.

### Time limits

`connect_timeout` (default 5 s) bounds each TCP connection attempt,
`io_timeout` (10 s) each read and write, and `total_timeout` (20 s) the whole
run, name resolution included. Addresses are tried one at a time, the two
families interleaved starting with the resolver's first answer, so a broken
IPv6 route costs one connection attempt, not the run. Windows' chain building
itself, which downloads the root, is one call into Windows that cannot be
interrupted; Windows bounds its downloads with its own timeouts.

### The pre-check

`Primer::skip_if_trusted` takes a root's SHA-256 fingerprint and skips the
connection when that root is already trusted for server authentication. The
crate's `trust_state` function reports the state of one root on its own.
Fingerprints are parsed strictly: exactly 64 hexadecimal digits, a colon or a
space allowed between two digits, nothing else (a SHA-1 thumbprint is
refused). The `roots` module has ISRG Root X1 and X2; check them against
<https://letsencrypt.org/certificates/>.

### Other platforms

Everywhere but Windows the crate has no dependency and does nothing: inputs
are still checked (so a mistake fails the same way everywhere), and
`Outcome::Unsupported` / `TrustState::Unsupported` are returned without
reading a store or opening a connection.

## A note on FIPS 140-3 builds

When your application verifies chains inside a validated module, the priming
handshake is still Schannel, outside it. It is not a security function of your
application: it carries none of your data, its keys protect nothing, and its
result decides nothing. The chain your client accepts is verified by your
module, against the root list it reads after priming.

## Minimum supported Rust version

Rust 1.100 (edition 2024).

## License

MIT; see `LICENSE`.
