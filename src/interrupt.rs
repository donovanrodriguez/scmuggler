//! Ctrl-C and termination signals (item 51).
//!
//! By default a signal ends the process at once, as it did before a handler
//! was installed. While a `Graceful` guard is alive (an export that holds a
//! staging directory, or an apply that is sending operations), the first
//! signal only sets a flag: the client then refuses to send another read
//! request and the apply stops before its next operation, so the staging
//! directory is removed and the report of the apply is printed. A second
//! signal ends the process at once.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

/// The exit status of a process that a signal ended at once (128 + SIGINT).
pub const EXIT_STATUS: u8 = 130;

static GRACEFUL: AtomicUsize = AtomicUsize::new(0);
static REQUESTED: AtomicBool = AtomicBool::new(false);

/// Whether a stop was asked for. A client holds one: the process-wide one
/// for a client that talks to a tenant, and one of its own that is never
/// set otherwise, so tests do not share state.
#[derive(Clone, Debug)]
pub struct Interrupt(Kind);

#[derive(Clone, Debug)]
enum Kind {
    Process,
    Own(Arc<AtomicBool>),
}

impl Interrupt {
    /// The flag the signal handler sets.
    pub fn of_the_process() -> Self {
        Interrupt(Kind::Process)
    }

    /// A flag of its own, not set.
    pub fn new() -> Self {
        Interrupt(Kind::Own(Arc::new(AtomicBool::new(false))))
    }

    pub fn requested(&self) -> bool {
        match &self.0 {
            Kind::Process => REQUESTED.load(Ordering::SeqCst),
            Kind::Own(flag) => flag.load(Ordering::SeqCst),
        }
    }

    /// Sets a flag of its own, for tests.
    #[cfg(test)]
    pub fn request(&self) {
        if let Kind::Own(flag) = &self.0 {
            flag.store(true, Ordering::SeqCst);
        }
    }
}

/// While one is alive, the first signal asks for a stop and does not end
/// the process.
pub struct Graceful(());

impl Graceful {
    pub fn begin() -> Self {
        GRACEFUL.fetch_add(1, Ordering::SeqCst);
        Graceful(())
    }
}

impl Drop for Graceful {
    fn drop(&mut self) {
        GRACEFUL.fetch_sub(1, Ordering::SeqCst);
    }
}

/// What a signal does.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// Set the flag and let the command wind down.
    Ask,
    /// End the process now.
    Exit,
}

/// A signal ends the process unless a command is winding-down capable
/// right now (`graceful`) and this is the first signal (`already` false).
pub fn action(graceful: bool, already: bool) -> Action {
    match graceful && !already {
        true => Action::Ask,
        false => Action::Exit,
    }
}

/// The line the first signal prints.
pub const ASKED: &str = "\ninterrupted: stopping after the request that is under way (press \
                         Ctrl-C again to stop at once; the outcome of a write that is under way \
                         is then not known)";

/// Installs the handler for Ctrl-C, SIGTERM, and SIGHUP, unless one of
/// them is ignored or handled already. Without it the process ends on a
/// signal as before.
pub fn install() {
    let handler = || {
        let graceful = GRACEFUL.load(Ordering::SeqCst) > 0;
        let already = REQUESTED.swap(true, Ordering::SeqCst);
        match action(graceful, already) {
            // A print that cannot panic: a panic when stderr is gone (a
            // terminal that hung up) would end this thread and leave every
            // later signal without an effect.
            Action::Ask => {
                use std::io::Write;
                let _ = writeln!(std::io::stderr(), "{ASKED}");
            }
            Action::Exit => std::process::exit(i32::from(EXIT_STATUS)),
        }
    };
    // `try_set_handler` leaves a signal alone that the parent process set
    // to be ignored or handled (`nohup`, a background job of a script): the
    // process then behaves as it did without a handler, for all three
    // signals, and that is no reason for a warning.
    match ctrlc::try_set_handler(handler) {
        Ok(()) | Err(ctrlc::Error::MultipleHandlers) => {}
        Err(ctrlc::Error::System(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => {
            use std::io::Write;
            let _ = writeln!(
                std::io::stderr(),
                "warning: cannot handle an interrupt ({e}); an interrupted run ends at once"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signal_ends_the_process_unless_a_command_can_wind_down() {
        assert_eq!(action(false, false), Action::Exit);
        assert_eq!(action(true, false), Action::Ask);
        // The second signal always ends it.
        assert_eq!(action(true, true), Action::Exit);
        assert_eq!(action(false, true), Action::Exit);
    }

    #[test]
    fn a_flag_of_its_own_is_set_only_by_its_owner() {
        let a = Interrupt::new();
        let b = a.clone();
        let other = Interrupt::new();
        assert!(!a.requested());
        b.request();
        assert!(a.requested());
        assert!(!other.requested());
        // The process flag is not set by a test.
        assert!(!Interrupt::of_the_process().requested());
    }

    // Goes into the `mod tests` of src/interrupt.rs, at its end.
    /// Review of item 51: the handler runs on the one thread of the
    /// `ctrlc` crate, in a loop without a panic guard. `eprintln!` panics
    /// when stderr cannot be written (a terminal that hung up, which is
    /// what SIGHUP reports, or a closed pipe), and a panic ends that
    /// thread, after which every later signal is swallowed: the second
    /// Ctrl-C no longer ends the process. The handler must write its line
    /// without a macro that panics. A source scan, because the handler
    /// cannot be driven in a unit test.
    #[test]
    fn rev51_bug_the_handler_cannot_panic_on_a_stderr_that_is_gone() {
        let source = include_str!("interrupt.rs");
        let install = source
            .split("pub fn install()")
            .nth(1)
            .and_then(|rest| rest.split("#[cfg(test)]").next())
            .expect("install is in this file");
        let handler = install
            .split("ctrlc::set_handler")
            .next()
            .expect("the handler closure comes first");
        assert!(
            !handler.contains("eprintln!") && !handler.contains("eprint!"),
            "the signal handler prints with a macro that panics when stderr is gone:\n{handler}"
        );
    }
}
