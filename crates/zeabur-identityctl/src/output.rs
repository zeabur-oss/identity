//! The only place that writes to stdout and stderr directly.
//!
//! Server diagnostics go through `tracing`. CLI subcommands print their results here, so that a
//! review of this module covers every byte the binary writes outside structured logs.

use std::io::{self, Write as _};

use crate::failure::Failure;

pub(crate) fn stdout(line: &str) -> Result<(), Failure> {
    let mut out = io::stdout().lock();
    writeln!(out, "{line}")
        .and_then(|()| out.flush())
        .map_err(|error| Failure::failed(format!("writing stdout: {error}")))
}

pub(crate) fn stderr(line: &str) -> Result<(), Failure> {
    writeln!(io::stderr().lock(), "{line}")
        .map_err(|error| Failure::failed(format!("writing stderr: {error}")))
}
