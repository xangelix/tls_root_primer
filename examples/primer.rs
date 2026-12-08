//! A small command line over the crate, for trying it on a machine:
//!
//! ```text
//! cargo run --example primer -- prime api.example.com 443
//! cargo run --example primer -- prime api.example.com 443 --skip-if-trusted <sha256>
//! cargo run --example primer -- trust <sha256>
//! ```
//!
//! `prime` prints the outcome (or the error) and exits 0 when Windows
//! accepted the chain or a listed root was already trusted, 1 for another
//! verdict, 2 for an error. `trust` prints the root's trust state.

use std::process::ExitCode;

use tls_root_primer::{Fingerprint, Outcome, Primer, trust_state};

const USAGE: &str = "usage: primer prime <host> <port> [--skip-if-trusted <sha256>]...\n       \
                     primer trust <sha256>";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["trust", fingerprint] => match fingerprint.parse::<Fingerprint>() {
            Ok(root) => match trust_state(&root) {
                Ok(state) => {
                    println!("{root}: {state}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("error: {error}");
                    ExitCode::from(2)
                }
            },
            Err(error) => {
                eprintln!("error: {error}");
                ExitCode::from(2)
            }
        },
        ["prime", host, port, rest @ ..] => {
            let Ok(port) = port.parse::<u16>() else {
                eprintln!("error: {port:?} is not a port\n{USAGE}");
                return ExitCode::from(2);
            };
            let mut primer = Primer::new();
            let mut rest = rest.iter();
            while let Some(flag) = rest.next() {
                let (&"--skip-if-trusted", Some(value)) = (flag, rest.next()) else {
                    eprintln!("{USAGE}");
                    return ExitCode::from(2);
                };
                match value.parse::<Fingerprint>() {
                    Ok(root) => primer = primer.skip_if_trusted(root),
                    Err(error) => {
                        eprintln!("error: {error}");
                        return ExitCode::from(2);
                    }
                }
            }
            let started = std::time::Instant::now();
            match primer.prime(host, port) {
                Ok(outcome) => {
                    println!(
                        "{outcome:?}: {outcome} ({} ms)",
                        started.elapsed().as_millis()
                    );
                    match outcome {
                        Outcome::Accepted | Outcome::AlreadyTrusted => ExitCode::SUCCESS,
                        _ => ExitCode::from(1),
                    }
                }
                Err(error) => {
                    eprintln!(
                        "error ({:?}): {error} ({} ms)",
                        error.kind(),
                        started.elapsed().as_millis()
                    );
                    ExitCode::from(2)
                }
            }
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
