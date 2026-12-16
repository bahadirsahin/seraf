//! `seraf`: the Seraf CLI used on CI runners. See the library for the commands.

use std::process::ExitCode;

use seraf::{Env, Options, Stdout, harden_process, run};

fn main() -> ExitCode {
    // Before anything is read, parsed or connected: a process that cannot harden itself
    // must not handle secrets.
    if let Err(e) = harden_process() {
        eprintln!(
            "seraf: cannot harden the process: {e}: check that this user may set resource limits, then try again"
        );
        return ExitCode::from(seraf::exit::ERROR);
    }
    let code = run(
        std::env::args_os(),
        &Env::from_process(),
        &mut Stdout,
        &mut std::io::stderr(),
        &Options::default(),
    );
    ExitCode::from(code)
}
