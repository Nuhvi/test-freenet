//! Global diagnostic flags and gateway-labeled stderr logging.

use std::fmt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

static VERBOSE: AtomicBool = AtomicBool::new(false);
static RAW: AtomicBool = AtomicBool::new(false);
static MAX_BYTES: AtomicUsize = AtomicUsize::new(1024);
static GATEWAY_LABEL: Mutex<String> = Mutex::new(String::new());

pub fn verbose() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}

pub fn raw() -> bool {
    RAW.load(Ordering::Relaxed)
}

pub fn max_bytes() -> usize {
    MAX_BYTES.load(Ordering::Relaxed)
}

pub fn configure(verbose: bool, raw: bool, max_bytes: usize) {
    VERBOSE.store(verbose, Ordering::Relaxed);
    RAW.store(raw, Ordering::Relaxed);
    MAX_BYTES.store(max_bytes, Ordering::Relaxed);
}

pub fn set_gateway_label(label: &str) {
    *GATEWAY_LABEL.lock().unwrap() = label.to_owned();
}

pub fn emit_vlog(args: fmt::Arguments<'_>) {
    if verbose() {
        emit_clog(args);
    }
}

pub fn emit_clog(args: fmt::Arguments<'_>) {
    let label = GATEWAY_LABEL.lock().unwrap();
    eprintln!("{}", crate::term::labeled(&label, args));
}
