//! How one priming run walks its endpoints and addresses, and how the trust
//! pre-check decides, written over the attempt itself so that the rules are
//! tested on every operating system. The Windows module supplies the
//! attempts (a TCP connection and a Schannel handshake).

use std::net::SocketAddr;
use std::time::Instant;

use crate::endpoint::Endpoint;
use crate::net;
use crate::{Error, ErrorKind, Fingerprint, Outcome, TrustState};

/// What the pre-check decides for the listed roots: `Some` to stop without a
/// connection, `None` to prime.
///
/// Any listed root trusted: [`Outcome::AlreadyTrusted`]. Every listed root
/// distrusted: [`Outcome::Distrusted`]. Otherwise (no root listed, or at
/// least one neither trusted nor distrusted): prime.
pub(crate) fn precheck(
    roots: &[Fingerprint],
    mut state: impl FnMut(&Fingerprint) -> Result<TrustState, Error>,
) -> Result<Option<Outcome>, Error> {
    if roots.is_empty() {
        return Ok(None);
    }
    let mut distrusted = 0_usize;
    for root in roots {
        match state(root)? {
            TrustState::Trusted => return Ok(Some(Outcome::AlreadyTrusted)),
            TrustState::Distrusted => distrusted += 1,
            TrustState::NotTrusted | TrustState::Unsupported => {}
        }
    }
    Ok((distrusted == roots.len()).then_some(Outcome::Distrusted))
}

/// How far an attempt got before it failed: a later stage says more about
/// what is wrong, so the run reports the failure that got furthest.
const fn stage(kind: ErrorKind) -> u8 {
    match kind {
        ErrorKind::Handshake => 3,
        ErrorKind::Connect => 2,
        ErrorKind::Resolve => 1,
        _ => 0,
    }
}

/// The failures of one run, in the order they happened.
#[derive(Default)]
struct Failures(Vec<Error>);

impl Failures {
    fn record(&mut self, error: Error) {
        self.0.push(error);
    }

    /// The run's error. When the deadline cut the run short:
    /// [`ErrorKind::TimedOut`], carrying the last cause seen. Otherwise the
    /// failure that got furthest (the later one on a tie).
    fn into_error(mut self, timed_out: bool, label: String) -> Error {
        if !timed_out {
            let mut furthest: Option<usize> = None;
            for (index, error) in self.0.iter().enumerate() {
                if furthest.is_none_or(|best| stage(error.kind()) >= stage(self.0[best].kind())) {
                    furthest = Some(index);
                }
            }
            if let Some(index) = furthest {
                return self.0.swap_remove(index);
            }
        }
        let error = Error::new(ErrorKind::TimedOut, "ran out of time priming").with_endpoint(label);
        match self.0.into_iter().rev().find_map(Error::into_source) {
            Some(source) => error.with_source(source),
            None => error,
        }
    }
}

/// Walk the endpoints in order until Windows accepts a chain.
///
/// `endpoint_run` primes one endpoint. An [`Outcome::Accepted`] ends the
/// walk; another verdict is remembered (the first one wins) and the walk goes
/// on, since another endpoint may chain to a root Windows can still supply.
/// Errors are remembered too. At the end: the first verdict, or else the
/// error that got furthest.
pub(crate) fn walk_endpoints(
    endpoints: &[Endpoint],
    deadline: Instant,
    mut endpoint_run: impl FnMut(&Endpoint) -> Result<Outcome, Error>,
) -> Result<Outcome, Error> {
    let mut verdict = None;
    let mut failures = Failures::default();
    let mut timed_out = false;
    for endpoint in endpoints {
        if net::remaining(deadline).is_zero() {
            timed_out = true;
            break;
        }
        match endpoint_run(endpoint) {
            Ok(Outcome::Accepted) => return Ok(Outcome::Accepted),
            Ok(other) => {
                verdict.get_or_insert(other);
            }
            // The deadline passed during this endpoint: its own error says
            // where the time went, and no endpoint is left time to try.
            Err(error) if error.kind() == ErrorKind::TimedOut => {
                return verdict.ok_or(error);
            }
            Err(error) => failures.record(error),
        }
    }
    if let Some(verdict) = verdict {
        return Ok(verdict);
    }
    let label = endpoints.first().map_or_else(String::new, Endpoint::label);
    Err(failures.into_error(timed_out, label))
}

/// One attempt at one address.
pub(crate) enum Attempt {
    /// Windows' chain building gave its verdict.
    Verdict(Outcome),
    /// The attempt failed before a verdict.
    Failed(Error),
}

/// Prime one endpoint: resolve it, then try its addresses in order until
/// one attempt reaches a verdict or the deadline passes.
pub(crate) fn run_endpoint(
    endpoint: &Endpoint,
    deadline: Instant,
    resolve: impl FnOnce(&Endpoint, Instant) -> Result<Vec<SocketAddr>, Error>,
    mut attempt: impl FnMut(SocketAddr) -> Attempt,
) -> Result<Outcome, Error> {
    let addresses = resolve(endpoint, deadline)?;
    let mut failures = Failures::default();
    let mut timed_out = false;
    for address in addresses {
        if net::remaining(deadline).is_zero() {
            timed_out = true;
            break;
        }
        match attempt(address) {
            Attempt::Verdict(outcome) => return Ok(outcome),
            Attempt::Failed(error) => {
                timed_out |= error.kind() == ErrorKind::TimedOut;
                failures.record(error.with_endpoint(endpoint.label()).with_address(address));
            }
        }
    }
    timed_out |= net::remaining(deadline).is_zero();
    Err(failures.into_error(timed_out, endpoint.label()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::io;
    use std::time::Duration;

    fn root(n: u8) -> Fingerprint {
        Fingerprint::from_bytes([n; 32])
    }

    fn states(list: &[TrustState]) -> impl FnMut(&Fingerprint) -> Result<TrustState, Error> + '_ {
        move |fingerprint| Ok(list[usize::from(fingerprint.as_bytes()[0])])
    }

    #[test]
    fn no_listed_root_primes() {
        let decided = precheck(&[], |_| panic!("no store is read")).expect("ok");
        assert_eq!(decided, None);
    }

    #[test]
    fn any_trusted_root_skips_priming() {
        use TrustState::{Distrusted, NotTrusted, Trusted};
        let list = [NotTrusted, Distrusted, Trusted];
        let decided = precheck(&[root(0), root(1), root(2)], states(&list)).expect("ok");
        assert_eq!(decided, Some(Outcome::AlreadyTrusted));
    }

    #[test]
    fn disallowed_wins_only_when_every_root_is_distrusted() {
        use TrustState::{Distrusted, NotTrusted};
        let list = [Distrusted, Distrusted, NotTrusted];
        assert_eq!(
            precheck(&[root(0), root(1)], states(&list)).expect("ok"),
            Some(Outcome::Distrusted)
        );
        // One alternative root is merely absent: Windows may still supply it.
        assert_eq!(
            precheck(&[root(0), root(2)], states(&list)).expect("ok"),
            None
        );
    }

    #[test]
    fn a_store_error_stops_the_precheck() {
        let error = precheck(&[root(0)], |_| {
            Err(Error::new(
                ErrorKind::CertStore,
                "reading the Disallowed store",
            ))
        })
        .expect_err("store error");
        assert_eq!(error.kind(), ErrorKind::CertStore);
    }

    fn endpoint(host: &str) -> Endpoint {
        Endpoint::parse(host, 443).expect("valid")
    }

    fn later() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    fn failed(kind: ErrorKind) -> Error {
        Error::new(kind, "test failure").with_source(io::Error::other(format!("{kind:?}")))
    }

    #[test]
    fn the_first_accepted_endpoint_ends_the_walk() {
        let tried = RefCell::new(Vec::new());
        let endpoints = [
            endpoint("a.example"),
            endpoint("b.example"),
            endpoint("c.example"),
        ];
        let outcome = walk_endpoints(&endpoints, later(), |e| {
            tried.borrow_mut().push(e.host.clone());
            match e.host.as_str() {
                "a.example" => Err(failed(ErrorKind::Connect)),
                _ => Ok(Outcome::Accepted),
            }
        })
        .expect("accepted");
        assert_eq!(outcome, Outcome::Accepted);
        assert_eq!(*tried.borrow(), ["a.example", "b.example"]);
    }

    #[test]
    fn a_rejection_does_not_end_the_walk_but_is_reported_when_nothing_is_accepted() {
        let endpoints = [
            endpoint("a.example"),
            endpoint("b.example"),
            endpoint("c.example"),
        ];
        let tried = RefCell::new(0);
        let outcome = walk_endpoints(&endpoints, later(), |e| {
            *tried.borrow_mut() += 1;
            match e.host.as_str() {
                "a.example" => Ok(Outcome::UntrustedRoot { code: 0x800B_0109 }),
                "b.example" => Ok(Outcome::Rejected { code: 1 }),
                _ => Err(failed(ErrorKind::Handshake)),
            }
        })
        .expect("a verdict");
        assert_eq!(outcome, Outcome::UntrustedRoot { code: 0x800B_0109 });
        assert_eq!(*tried.borrow(), 3);

        let outcome = walk_endpoints(&endpoints, later(), |e| match e.host.as_str() {
            "c.example" => Ok(Outcome::Accepted),
            _ => Ok(Outcome::Rejected { code: 2 }),
        })
        .expect("accepted");
        assert_eq!(outcome, Outcome::Accepted);
    }

    #[test]
    fn without_a_verdict_the_furthest_failure_is_reported() {
        let endpoints = [
            endpoint("a.example"),
            endpoint("b.example"),
            endpoint("c.example"),
        ];
        let error = walk_endpoints(&endpoints, later(), |e| match e.host.as_str() {
            "a.example" => Err(failed(ErrorKind::Resolve)),
            "b.example" => Err(failed(ErrorKind::Handshake)),
            _ => Err(failed(ErrorKind::Connect)),
        })
        .expect_err("no verdict");
        assert_eq!(error.kind(), ErrorKind::Handshake);
    }

    #[test]
    fn a_passed_deadline_ends_the_walk_as_timed_out_with_the_last_cause() {
        let endpoints = [endpoint("a.example"), endpoint("b.example")];
        let error = walk_endpoints(&endpoints, Instant::now(), |_| panic!("no time to try"))
            .expect_err("no time");
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        assert_eq!(error.endpoint(), Some("a.example:443"));

        // An endpoint that ran out of time reports it itself.
        let error =
            walk_endpoints(&endpoints, later(), |e| match e.host.as_str() {
                "a.example" => Err(failed(ErrorKind::Connect)),
                _ => Err(Error::new(ErrorKind::TimedOut, "ran out of time priming")
                    .with_endpoint(e.label())),
            })
            .expect_err("timed out");
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        assert_eq!(error.endpoint(), Some("b.example:443"));

        // A verdict from an earlier endpoint still wins.
        let outcome = walk_endpoints(&endpoints, later(), |e| match e.host.as_str() {
            "a.example" => Ok(Outcome::Rejected { code: 3 }),
            _ => Err(Error::new(ErrorKind::TimedOut, "ran out of time priming")),
        })
        .expect("the verdict");
        assert_eq!(outcome, Outcome::Rejected { code: 3 });
    }

    fn address(last: u8) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, last], 443))
    }

    #[test]
    fn addresses_are_tried_until_a_verdict() {
        let tried = RefCell::new(Vec::new());
        let outcome = run_endpoint(
            &endpoint("a.example"),
            later(),
            |_, _| Ok(vec![address(1), address(2), address(3)]),
            |a| {
                tried.borrow_mut().push(a);
                if a == address(1) {
                    Attempt::Failed(failed(ErrorKind::Connect))
                } else {
                    Attempt::Verdict(Outcome::UntrustedRoot { code: 0x800B_010A })
                }
            },
        )
        .expect("a verdict");
        assert_eq!(outcome, Outcome::UntrustedRoot { code: 0x800B_010A });
        assert_eq!(*tried.borrow(), [address(1), address(2)]);
    }

    #[test]
    fn a_resolve_failure_is_the_endpoints_failure() {
        let error = run_endpoint(
            &endpoint("a.example"),
            later(),
            |_, _| Err(failed(ErrorKind::Resolve)),
            |_| panic!("nothing to try"),
        )
        .expect_err("no address");
        assert_eq!(error.kind(), ErrorKind::Resolve);
    }

    #[test]
    fn failed_addresses_report_the_furthest_with_endpoint_and_address() {
        let error = run_endpoint(
            &endpoint("a.example"),
            later(),
            |_, _| Ok(vec![address(1), address(2), address(3)]),
            |a| {
                Attempt::Failed(failed(if a == address(2) {
                    ErrorKind::Handshake
                } else {
                    ErrorKind::Connect
                }))
            },
        )
        .expect_err("all failed");
        assert_eq!(error.kind(), ErrorKind::Handshake);
        assert_eq!(error.endpoint(), Some("a.example:443"));
        assert_eq!(error.address(), Some(address(2)));
    }

    #[test]
    fn an_attempt_that_used_up_the_time_makes_the_endpoint_time_out() {
        let deadline = Instant::now() + Duration::from_millis(50);
        let tried = RefCell::new(0);
        let error = run_endpoint(
            &endpoint("a.example"),
            deadline,
            |_, _| Ok(vec![address(1), address(2)]),
            |_| {
                *tried.borrow_mut() += 1;
                std::thread::sleep(Duration::from_millis(100));
                Attempt::Failed(failed(ErrorKind::Connect))
            },
        )
        .expect_err("timed out");
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        assert_eq!(*tried.borrow(), 1, "the second address is never tried");
        assert!(error.to_string().contains("Connect"), "{error}");
    }
}
