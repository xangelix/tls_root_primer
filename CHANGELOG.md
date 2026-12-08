# Changelog

## v0.2.0

A rewrite with a new, breaking API. Nothing of 0.1's code is kept.

### Why

- 0.1 primed against Let's Encrypt's test sites. The chain that failed is the
  caller's own server's: priming now goes to the endpoint the caller names,
  so whatever root that server's chain needs is the one Windows fetches.
- 0.1 depended on `native-tls` (and through its `docs-only` feature, on
  OpenSSL when documentation was built off Windows). Builds that must keep a
  second TLS stack and OpenSSL out of their dependency graph could not use it.
  0.2 depends on `schannel` alone, and only on Windows.
- 0.1 parsed SHA-1 fingerprints by skipping any character that was not a
  hexadecimal digit, so a mistyped value silently matched nothing. 0.2 takes
  SHA-256 fingerprints, parsed strictly.
- 0.1 could block without bound (name resolution had no limit, and the total
  time grew with every address), had no way through a proxy, and reported
  only success or failure.

### Changes

- New: `Primer`, a builder with connect, I/O and total time limits, and
  `prime(host, port)`, `prime_any(endpoints)` and `prime_stream(server_name,
  stream)` (a connection the caller opened, for example through a proxy).
- New: `Outcome`, Windows' verdict on the chain (`Accepted`, `UntrustedRoot`,
  `Rejected`, `Distrusted`) or why no connection was made (`AlreadyTrusted`,
  `Unsupported`). A verdict is not an error; an `Error` (with an `ErrorKind`)
  means Windows gave none.
- New: `trust_state(&Fingerprint)` and `Primer::skip_if_trusted`, the
  pre-check by SHA-256 fingerprint. A Disallowed store wins over every trusted
  store. (The priming handshake's verdict is not a distrust check: see
  `Outcome::Distrusted`.)
- New: `Fingerprint` (SHA-256, strict parsing), and `roots::ISRG_ROOT_X1` /
  `roots::ISRG_ROOT_X2`.
- Endpoints are checked and deduplicated; addresses are deduplicated and the
  two families interleaved, so a broken IPv6 route costs one attempt.
- Name resolution is held to the total time limit.
- The priming handshake sends no application data (0.1 sent an HTTP `HEAD`
  request) and closes with `close_notify`.
- Removed: `prime_cert`, `PrimerError`, `Result`, the `windows` module, the
  `docs-only` feature and the `UNSAFE_LETS_ENCRYPT_*` SHA-1 constants.
- Removed dependencies: `native-tls`, `thiserror`, `tracing`. The crate no
  longer logs; `Outcome` and `Error` carry what a log line needs.
- docs.rs builds the Windows documentation by cross-compiling (no feature).
- Minimum supported Rust version: 1.100 (edition 2024).
- Added the `LICENSE` file (MIT, as the manifest always declared).

### Migrating from 0.1

```rust,ignore
// 0.1
tls_root_primer::prime_cert(
    &[tls_root_primer::UNSAFE_LETS_ENCRYPT_ISRG_ROOT_X1_FINGERPRINT],
    &["valid-isrgrootx1.letsencrypt.org"],
)?;

// 0.2: your own server; the pre-check is optional
let outcome = tls_root_primer::Primer::new()
    .skip_if_trusted(tls_root_primer::roots::ISRG_ROOT_X1)
    .prime("api.example.com", 443)?;
```

## v0.1.6

- Urgent Fix: missing `HashSet` import

## v0.1.5

- De-deplicate input priming domains
- Prefer IPv4 first
- A few more hex tests
