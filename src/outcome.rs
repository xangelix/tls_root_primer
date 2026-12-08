//! What a priming run and a trust pre-check report.

use std::fmt;

/// What priming did, and what Windows said about the server's chain.
///
/// This is information for the caller's logs and error messages, never a
/// trust decision. [`Accepted`](Outcome::Accepted) does not make the server
/// trustworthy to the caller: the caller still verifies the chain with its
/// own verifier, against the root list it reads again after priming.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Outcome {
    /// Not Windows: nothing was read and no connection was made.
    Unsupported,
    /// The pre-check found one of the listed roots trusted for server
    /// authentication (see [`TrustState::Trusted`]); no connection was made.
    AlreadyTrusted,
    /// Every listed root is in a Disallowed store (the pre-check; no
    /// connection made), or Windows' verdict was `TRUST_E_EXPLICIT_DISTRUST`.
    ///
    /// A priming handshake's verdict is **not** a distrust check. Windows'
    /// chain building avoids a distrusted root when another path exists and
    /// may fetch that other root to take it (a chain to ISRG Root X1, with X1
    /// distrusted, was accepted through ISRG Root X2, which Windows
    /// installed). And Schannel's client validation does not check the root
    /// itself for distrust: with every path ending in a distrusted root, the
    /// verdict was still [`Accepted`](Outcome::Accepted) (observed on
    /// Windows 11 in December 2026; `certutil -verify`, which checks the
    /// root, reported the distrust). To honor the Disallowed stores, use the
    /// pre-check ([`trust_state`](crate::trust_state),
    /// [`Primer::skip_if_trusted`](crate::Primer::skip_if_trusted)), which
    /// reads them.
    Distrusted,
    /// Windows' chain building accepted the server's chain: it reached a root
    /// Windows trusts for server authentication, possibly one it installed
    /// during this run.
    Accepted,
    /// Windows' chain building did not reach a trusted root
    /// (`CERT_E_UNTRUSTEDROOT` or `CERT_E_CHAINING`). Automatic root update
    /// had its chance and supplied none: it is turned off (Group Policy
    /// "Turn off Automatic Root Certificates Update"), Windows Update is
    /// unreachable from this machine, or the root is not one Microsoft
    /// distributes.
    UntrustedRoot {
        /// The Windows error code (an `HRESULT`).
        code: u32,
    },
    /// Windows' chain building gave another verdict: an expired or revoked
    /// certificate, a name that does not match, a certificate not meant for
    /// server authentication, …
    Rejected {
        /// The Windows error code (an `HRESULT`).
        code: u32,
    },
}

/// `CERT_E_UNTRUSTEDROOT`: the chain ends in a root that is not trusted.
#[cfg(any(windows, test))]
pub(crate) const CERT_E_UNTRUSTEDROOT: u32 = 0x800B_0109;
/// `CERT_E_CHAINING`: no chain could be built to a trusted root.
#[cfg(any(windows, test))]
pub(crate) const CERT_E_CHAINING: u32 = 0x800B_010A;
/// `TRUST_E_EXPLICIT_DISTRUST`: a certificate of the chain is distrusted.
#[cfg(any(windows, test))]
pub(crate) const TRUST_E_EXPLICIT_DISTRUST: u32 = 0x800B_0111;

impl Outcome {
    /// The outcome for a chain-policy verdict: `0` when Windows accepted the
    /// chain, otherwise its error code.
    #[cfg(any(windows, test))]
    pub(crate) const fn from_verdict(code: u32) -> Self {
        match code {
            0 => Self::Accepted,
            CERT_E_UNTRUSTEDROOT | CERT_E_CHAINING => Self::UntrustedRoot { code },
            TRUST_E_EXPLICIT_DISTRUST => Self::Distrusted,
            code => Self::Rejected { code },
        }
    }

    /// Whether a TLS handshake reached Windows' chain building in this run
    /// (the four verdicts), as opposed to the pre-check deciding or nothing
    /// to do. [`Distrusted`](Outcome::Distrusted) counts as a verdict here
    /// even when the pre-check produced it, since it is final either way.
    #[must_use]
    pub const fn is_verdict(&self) -> bool {
        matches!(
            self,
            Self::Distrusted | Self::Accepted | Self::UntrustedRoot { .. } | Self::Rejected { .. }
        )
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported => f.write_str("not Windows: nothing to prime"),
            Self::AlreadyTrusted => {
                f.write_str("a listed root is already trusted for server authentication")
            }
            Self::Distrusted => f.write_str(
                "an administrator distrusts a certificate of the chain (Disallowed store)",
            ),
            Self::Accepted => f.write_str("Windows' chain building accepted the server's chain"),
            Self::UntrustedRoot { code } => write!(
                f,
                "Windows' chain building reached no trusted root (0x{code:08X}): automatic root \
                 update supplied none (turned off by policy, Windows Update unreachable, or a \
                 root Microsoft does not distribute)"
            ),
            Self::Rejected { code } => write!(
                f,
                "Windows' chain building rejected the server's chain (0x{code:08X})"
            ),
        }
    }
}

/// Whether Windows trusts a root, as [`trust_state`](crate::trust_state)
/// reads it from the certificate stores.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TrustState {
    /// Not Windows: no store was read.
    Unsupported,
    /// In the current user's `Root` store view (which includes the machine's
    /// `Root` and `AuthRoot` stores and roots deployed by Group Policy),
    /// valid for server authentication and inside its validity period, and
    /// in no Disallowed store. The first three conditions are the filter
    /// `rustls-native-certs` applies when it loads Windows' root list (it
    /// does not read the Disallowed stores).
    Trusted,
    /// In the machine's or the current user's Disallowed store. Disallowed
    /// wins over every trusted store, as it does in Windows' own chain
    /// building.
    Distrusted,
    /// Not in a trusted store, or there but restricted to other purposes or
    /// outside its validity period.
    NotTrusted,
}

impl fmt::Display for TrustState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "not Windows: no store read",
            Self::Trusted => "trusted for server authentication",
            Self::Distrusted => "distrusted (Disallowed store)",
            Self::NotTrusted => "not trusted for server authentication",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdicts_map_to_outcomes() {
        assert_eq!(Outcome::from_verdict(0), Outcome::Accepted);
        assert_eq!(
            Outcome::from_verdict(0x800B_0109),
            Outcome::UntrustedRoot { code: 0x800B_0109 }
        );
        assert_eq!(
            Outcome::from_verdict(0x800B_010A),
            Outcome::UntrustedRoot { code: 0x800B_010A }
        );
        assert_eq!(Outcome::from_verdict(0x800B_0111), Outcome::Distrusted);
        // CERT_E_EXPIRED, CERT_E_CN_NO_MATCH, CRYPT_E_REVOKED.
        for code in [0x800B_0101, 0x800B_010F, 0x8009_2010] {
            assert_eq!(Outcome::from_verdict(code), Outcome::Rejected { code });
        }
    }

    #[test]
    fn only_verdicts_are_verdicts() {
        assert!(!Outcome::Unsupported.is_verdict());
        assert!(!Outcome::AlreadyTrusted.is_verdict());
        assert!(Outcome::Distrusted.is_verdict());
        assert!(Outcome::Accepted.is_verdict());
        assert!(Outcome::UntrustedRoot { code: 1 }.is_verdict());
        assert!(Outcome::Rejected { code: 1 }.is_verdict());
    }

    #[test]
    fn messages_name_the_code_in_hex() {
        let text = Outcome::UntrustedRoot { code: 0x800B_0109 }.to_string();
        assert!(text.contains("0x800B0109"), "{text}");
        assert!(text.contains("turned off by policy"), "{text}");
        assert!(
            Outcome::Rejected { code: 0x800B_0101 }
                .to_string()
                .contains("0x800B0101")
        );
        assert_eq!(
            TrustState::Distrusted.to_string(),
            "distrusted (Disallowed store)"
        );
    }
}
