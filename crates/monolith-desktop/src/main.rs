//! The Monolith desktop client. See the library of this crate.

// No console window on Windows.
#![windows_subsystem = "windows"]
// Wrong arguments, and a start that failed, are told to whoever started the
// client from a terminal.
#![allow(clippy::print_stderr)]

// `fuzzing` gives the session layer handshakes with fixed ephemeral keys,
// for the fuzz targets. A product must never be built that way.
#[cfg(fuzzing)]
compile_error!("a program must not be built with --cfg fuzzing");

use std::process::ExitCode;

use monolith_desktop::Options;

fn main() -> ExitCode {
    // First, before any thread starts.
    let started = monolith_desktop::keep_memory_private().and_then(|()| {
        match Options::parse(std::env::args_os().skip(1)) {
            Ok(options) => monolith_desktop::run(options).map(|()| ExitCode::SUCCESS),
            Err(usage) => {
                eprintln!("{usage}");
                Ok(ExitCode::from(64))
            }
        }
    });
    started.unwrap_or_else(|error| {
        eprintln!("{error}");
        ExitCode::FAILURE
    })
}
