//! Host harness for Lichen. Runs the same protocol the firmware runs, so results
//! here are directly comparable with results from the board.

mod fault;
mod fragment;
mod provision;
mod rng;
mod session;

use std::process::ExitCode;

const USAGE: &str = "\
lichen - post-quantum secure file transfer

USAGE:
    lichen demo [--size BYTES]   run a full session in-process and report timings
    lichen fault                 injection matrix: where each kind of tampering is caught
    lichen fragment [--mtu N]    fragment counts for the handshake at a given MTU
    lichen provision             generate an identity key for a pair of boards
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();

    let result = match argv.first().copied() {
        Some("demo") => session::run(flag(&argv, "--size").unwrap_or(4096)),
        Some("fault") => fault::run(),
        Some("fragment") => fragment::run(flag(&argv, "--mtu").unwrap_or(250)),
        Some("provision") => provision::run(),
        Some("-h") | Some("--help") | Some("help") => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => {
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn flag(argv: &[&str], name: &str) -> Option<usize> {
    let i = argv.iter().position(|a| *a == name)?;
    argv.get(i + 1)?.parse().ok()
}
