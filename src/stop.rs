//! Graceful Ctrl-C. The first press asks every tool to wrap up and keep what
//! it has found so far; the second one quits at once.
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::LazyLock;
use tokio::sync::Notify;

static STOP: AtomicBool = AtomicBool::new(false);
static WAKE: LazyLock<Notify> = LazyLock::new(Notify::new);

/// True once the user asked to stop. Worker loops check this before each new job.
pub fn requested() -> bool { STOP.load(SeqCst) }

/// Ask everything to stop, as Ctrl-C does.
pub fn request() {
    STOP.store(true, SeqCst);
    WAKE.notify_waiters();
}

/// Resolves when a stop is requested. Use it in `select!` around long waits.
pub async fn wait() {
    let n = WAKE.notified();
    tokio::pin!(n);
    // Register first, then look at the flag, so a request in between is not lost.
    n.as_mut().enable();
    if !requested() { n.await; }
}

/// Start listening for Ctrl-C. Call once from inside the runtime.
pub fn install() {
    tokio::spawn(async {
        if tokio::signal::ctrl_c().await.is_err() { return; }
        eprintln!();
        crate::ui::warn("stopping, results so far are kept (press Ctrl-C again to quit now)");
        request();
        if tokio::signal::ctrl_c().await.is_ok() { std::process::exit(130); }
    });
}
