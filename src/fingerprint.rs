//! SHA-256 certificate fingerprints, parsed strictly.

use std::fmt;
use std::str::FromStr;

/// The SHA-256 digest of a certificate's DER encoding: what Windows calls the
/// certificate's SHA-256 hash, `openssl x509 -fingerprint -sha256` prints, and
/// a CA publishes beside its root.
///
/// Only SHA-256 is accepted. A SHA-1 thumbprint (40 hex digits, the
/// `Thumbprint` column of `certutil` and PowerShell) is refused with
/// [`ParseFingerprintErrorKind::Length`].
///
/// # Parsing
///
/// [`Fingerprint::parse`] (and [`FromStr`]) accept exactly 64 hexadecimal
/// digits, upper or lower case. A single colon or a single space may separate
/// two digits, so `96:BC:EC:…`, `96 bc ec …` and `96bcec…` all parse. Anything
/// else is an error: another character, a separator at either end, two
/// separators in a row, or a digit count other than 64. Leading or trailing
/// whitespace is not trimmed.
///
/// [`Display`](fmt::Display) writes 64 lower-case digits without separators,
/// which parse back to the same value.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// The number of hexadecimal digits in a SHA-256 fingerprint.
    pub const HEX_DIGITS: usize = 64;

    /// A fingerprint from its 32 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The fingerprint's 32 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Parse a SHA-256 fingerprint written in hexadecimal (see the
    /// [type's documentation](Fingerprint#parsing) for the accepted forms).
    ///
    /// # Errors
    ///
    /// [`ParseFingerprintError`] naming the first problem found.
    pub fn parse(text: &str) -> Result<Self, ParseFingerprintError> {
        if text.is_empty() {
            return Err(ParseFingerprintError::new(ParseFingerprintErrorKind::Empty));
        }
        let mut bytes = [0_u8; 32];
        let mut digits = 0_usize;
        let mut previous_was_separator = false;
        for (index, ch) in text.char_indices() {
            if ch == ':' || ch == ' ' {
                if digits == 0 || previous_was_separator || index + 1 == text.len() {
                    return Err(ParseFingerprintError::new(
                        ParseFingerprintErrorKind::Separator { index },
                    ));
                }
                previous_was_separator = true;
                continue;
            }
            previous_was_separator = false;
            let Some(value) = ch.to_digit(16) else {
                return Err(ParseFingerprintError::new(
                    ParseFingerprintErrorKind::InvalidCharacter { ch, index },
                ));
            };
            if digits < Self::HEX_DIGITS {
                let byte = &mut bytes[digits / 2];
                // `to_digit(16)` is below 16: the narrowing is lossless.
                let nibble = u8::try_from(value).unwrap_or(0);
                *byte = if digits.is_multiple_of(2) {
                    nibble << 4
                } else {
                    *byte | nibble
                };
            }
            digits += 1;
        }
        if digits == Self::HEX_DIGITS {
            Ok(Self(bytes))
        } else {
            Err(ParseFingerprintError::new(
                ParseFingerprintErrorKind::Length { digits },
            ))
        }
    }
}

impl FromStr for Fingerprint {
    type Err = ParseFingerprintError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

impl From<[u8; 32]> for Fingerprint {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({self})")
    }
}

/// Why a fingerprint did not parse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseFingerprintError {
    kind: ParseFingerprintErrorKind,
}

impl ParseFingerprintError {
    const fn new(kind: ParseFingerprintErrorKind) -> Self {
        Self { kind }
    }

    /// What was wrong.
    #[must_use]
    pub const fn kind(&self) -> &ParseFingerprintErrorKind {
        &self.kind
    }
}

/// The problem a [`ParseFingerprintError`] names.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseFingerprintErrorKind {
    /// The text was empty.
    Empty,
    /// A character that is neither a hexadecimal digit nor a separator.
    InvalidCharacter {
        /// The character.
        ch: char,
        /// Its byte offset in the text.
        index: usize,
    },
    /// A separator (colon or space) at either end or next to another one.
    Separator {
        /// Its byte offset in the text.
        index: usize,
    },
    /// Not 64 hexadecimal digits.
    Length {
        /// How many digits the text held.
        digits: usize,
    },
}

impl fmt::Display for ParseFingerprintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid SHA-256 fingerprint: ")?;
        match &self.kind {
            ParseFingerprintErrorKind::Empty => f.write_str("the text is empty"),
            ParseFingerprintErrorKind::InvalidCharacter { ch, index } => write!(
                f,
                "{ch:?} at byte {index} is neither a hexadecimal digit nor a separator \
                 (a colon or a space)"
            ),
            ParseFingerprintErrorKind::Separator { index } => write!(
                f,
                "the separator at byte {index} does not stand between two hexadecimal digits"
            ),
            ParseFingerprintErrorKind::Length { digits: 40 } => f.write_str(
                "40 hexadecimal digits is a SHA-1 thumbprint; a SHA-256 fingerprint has 64",
            ),
            ParseFingerprintErrorKind::Length { digits } => write!(
                f,
                "{digits} hexadecimal digit(s); a SHA-256 fingerprint has exactly 64"
            ),
        }
    }
}

impl std::error::Error for ParseFingerprintError {}

#[cfg(test)]
mod tests {
    use super::*;

    const X1_HEX: &str = "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6";
    const X1_COLONS: &str = "96:BC:EC:06:26:49:76:F3:74:60:77:9A:CF:28:C5:A7:\
                             CF:E8:A3:C0:AA:E1:1A:8F:FC:EE:05:C0:BD:DF:08:C6";

    fn kind(text: &str) -> ParseFingerprintErrorKind {
        Fingerprint::parse(text).expect_err(text).kind().clone()
    }

    #[test]
    fn plain_lower_case_parses_and_round_trips() {
        let fingerprint = Fingerprint::parse(X1_HEX).expect("parses");
        assert_eq!(fingerprint.as_bytes()[0], 0x96);
        assert_eq!(fingerprint.as_bytes()[31], 0xc6);
        assert_eq!(fingerprint.to_string(), X1_HEX);
        assert_eq!(
            fingerprint.to_string().parse::<Fingerprint>(),
            Ok(fingerprint)
        );
    }

    #[test]
    fn colons_spaces_and_case_are_the_same_value() {
        let plain = Fingerprint::parse(X1_HEX).expect("plain");
        assert_eq!(Fingerprint::parse(X1_COLONS), Ok(plain));
        assert_eq!(Fingerprint::parse(&X1_COLONS.replace(':', " ")), Ok(plain));
        assert_eq!(Fingerprint::parse(&X1_HEX.to_ascii_uppercase()), Ok(plain));
        // Groups of four, as some tools print them.
        let grouped: String = X1_HEX
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).expect("ascii"))
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(Fingerprint::parse(&grouped), Ok(plain));
        // A mix of the two separators is still only separators.
        let mixed = X1_COLONS.replacen(':', " ", 5);
        assert_eq!(Fingerprint::parse(&mixed), Ok(plain));
    }

    #[test]
    fn the_empty_text_is_refused() {
        assert_eq!(kind(""), ParseFingerprintErrorKind::Empty);
    }

    #[test]
    fn a_sha1_thumbprint_is_refused_and_named() {
        let error =
            Fingerprint::parse("CABD2A79A1076A31F21D253635CB039D4329A5E8").expect_err("sha1");
        assert_eq!(
            error.kind(),
            &ParseFingerprintErrorKind::Length { digits: 40 }
        );
        assert!(error.to_string().contains("SHA-1"), "{error}");
    }

    #[test]
    fn one_digit_too_few_or_too_many_is_refused() {
        assert_eq!(
            kind(&X1_HEX[..63]),
            ParseFingerprintErrorKind::Length { digits: 63 }
        );
        assert_eq!(
            kind(&format!("{X1_HEX}0")),
            ParseFingerprintErrorKind::Length { digits: 65 }
        );
        assert_eq!(
            kind(&format!("{X1_HEX}{X1_HEX}")),
            ParseFingerprintErrorKind::Length { digits: 128 }
        );
    }

    #[test]
    fn other_separators_and_characters_are_refused() {
        for (text, ch, index) in [
            (X1_COLONS.replacen(':', "-", 1), '-', 2),
            (X1_COLONS.replacen(':', ".", 1), '.', 2),
            (X1_COLONS.replacen(':', "\t", 1), '\t', 2),
            (format!("0x{}", &X1_HEX[2..]), 'x', 1),
            (format!("{}g", &X1_HEX[..63]), 'g', 63),
            (format!("{X1_HEX}\n"), '\n', 64),
            (format!("{}\u{e9}", &X1_HEX[..63]), '\u{e9}', 63),
        ] {
            assert_eq!(
                kind(&text),
                ParseFingerprintErrorKind::InvalidCharacter { ch, index },
                "{text:?}"
            );
        }
    }

    #[test]
    fn whitespace_around_the_value_is_not_trimmed() {
        assert_eq!(
            kind(&format!(" {X1_HEX}")),
            ParseFingerprintErrorKind::Separator { index: 0 }
        );
        assert_eq!(
            kind(&format!("{X1_HEX} ")),
            ParseFingerprintErrorKind::Separator { index: 64 }
        );
    }

    #[test]
    fn misplaced_separators_are_refused() {
        assert_eq!(
            kind(&format!(":{X1_HEX}")),
            ParseFingerprintErrorKind::Separator { index: 0 }
        );
        assert_eq!(
            kind(&format!("{X1_HEX}:")),
            ParseFingerprintErrorKind::Separator { index: 64 }
        );
        assert_eq!(
            kind(&X1_COLONS.replacen(':', "::", 1)),
            ParseFingerprintErrorKind::Separator { index: 3 }
        );
        assert_eq!(
            kind(&X1_COLONS.replacen(':', ": ", 1)),
            ParseFingerprintErrorKind::Separator { index: 3 }
        );
    }

    #[test]
    fn errors_say_what_was_wrong() {
        let message = Fingerprint::parse("96-bc").expect_err("dash").to_string();
        assert!(
            message.starts_with("invalid SHA-256 fingerprint: "),
            "{message}"
        );
        assert!(message.contains("'-' at byte 2"), "{message}");
        let message = Fingerprint::parse("96bc").expect_err("short").to_string();
        assert!(message.contains("4 hexadecimal digit(s)"), "{message}");
    }

    #[test]
    fn debug_shows_the_hex() {
        let fingerprint = Fingerprint::parse(X1_HEX).expect("parses");
        assert_eq!(format!("{fingerprint:?}"), format!("Fingerprint({X1_HEX})"));
    }

    #[test]
    fn bytes_round_trip() {
        let bytes = [7_u8; 32];
        assert_eq!(Fingerprint::from_bytes(bytes).as_bytes(), &bytes);
        assert_eq!(Fingerprint::from(bytes), Fingerprint::from_bytes(bytes));
    }
}
