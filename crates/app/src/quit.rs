//! Stopping the runner cleanly when the app quits.
//!
//! Closing the window (or Cmd+Q, or a SIGTERM) ends the Dioxus event loop, and the
//! process exits right after it. The runner used to be dropped with it, so it never
//! sent its goodbye beat: the other members kept showing us online until their
//! staleness sweep, and when we came back nobody saw us "come online", so nobody
//! answered and everyone read "unknown" on our side for minutes. Now the last
//! event the loop delivers ([`tao`'s `LoopDestroyed`]) blocks the UI thread, for a
//! bounded time, while the runner says goodbye, saves its media counters and closes
//! the transport.
//!
//! [`tao`'s `LoopDestroyed`]: dioxus::desktop::tao::event::Event::LoopDestroyed

use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;

use harmony_runner::RunnerHandle;
use tokio::task::JoinHandle;

/// The longest we hold the exit for the runner: its goodbye (2 s) and helper
/// teardown (2 s) are each bounded, plus the transport's own close.
pub(crate) const QUIT_TIMEOUT: Duration = Duration::from_secs(6);

/// The running session's runner, kept here so the exit path can stop it.
static RUNNER: Mutex<Option<(RunnerHandle, JoinHandle<()>)>> = Mutex::new(None);

/// Remember the session's runner (a new session replaces the old one).
pub(crate) fn register(handle: RunnerHandle, join: JoinHandle<()>) {
    if let Ok(mut slot) = RUNNER.lock() {
        *slot = Some((handle, join));
    }
}

/// Stop the registered runner (if any) and wait until it has finished, at most
/// [`QUIT_TIMEOUT`]. Called from the event loop's last event, on the UI thread.
pub(crate) fn stop_runner_blocking() {
    let Some((handle, join)) = RUNNER.lock().ok().and_then(|mut slot| slot.take()) else {
        return;
    };
    tracing::info!("stopping the runner at exit");
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        tracing::warn!("no runtime at exit; the runner stops without a goodbye");
        return;
    };
    let stopped = block_until_done(
        &runtime,
        async move {
            handle.shutdown().await;
            let _ = join.await;
        },
        QUIT_TIMEOUT,
    );
    if !stopped {
        tracing::warn!(timeout = ?QUIT_TIMEOUT, "the runner did not stop in time at exit");
    }
}

/// Run `work` on `runtime`'s worker threads and block THIS thread until it
/// finishes or `timeout` passes. `true` when it finished. The caller must not be a
/// worker of `runtime` (the UI thread is not: it only `block_on`s the event loop).
pub(crate) fn block_until_done(
    runtime: &tokio::runtime::Handle,
    work: impl Future<Output = ()> + Send + 'static,
    timeout: Duration,
) -> bool {
    let (done, finished) = std::sync::mpsc::channel();
    runtime.spawn(async move {
        work.await;
        let _ = done.send(());
    });
    finished.recv_timeout(timeout).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_time()
            .build()
            .unwrap()
    }

    #[test]
    fn waits_for_work_that_finishes() {
        let rt = runtime();
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = flag.clone();
        let done = block_until_done(
            rt.handle(),
            async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                seen.store(true, std::sync::atomic::Ordering::SeqCst);
            },
            Duration::from_secs(5),
        );
        assert!(done);
        assert!(flag.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn gives_up_on_work_that_hangs() {
        let rt = runtime();
        let started = std::time::Instant::now();
        let done = block_until_done(
            rt.handle(),
            std::future::pending::<()>(),
            Duration::from_millis(100),
        );
        assert!(!done);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn stopping_with_nothing_registered_is_a_no_op() {
        stop_runner_blocking();
    }
}
