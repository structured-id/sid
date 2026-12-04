// SPDX-License-Identifier: AGPL-3.0-only
//! A pause of the next sign-in after its last credential check and before
//! its session commit, so a test can complete another transaction in that
//! window. Test support only: the release build has no such pause.

use tokio::sync::{Mutex, oneshot};

/// The pause armed for the next sign-in: it signals arrival and waits.
type Armed = (oneshot::Sender<()>, oneshot::Receiver<()>);

static NEXT: Mutex<Option<Armed>> = Mutex::const_new(None);

/// A sign-in held before its session commit.
pub struct Paused {
    /// Resolves once the sign-in reached the pause.
    pub reached: oneshot::Receiver<()>,
    /// Sent to let the sign-in commit.
    pub resume: oneshot::Sender<()>,
}

/// Hold the next sign-in of this process before its session commit.
pub async fn pause_next() -> Paused {
    let (reached_tx, reached) = oneshot::channel();
    let (resume, resume_rx) = oneshot::channel();
    *NEXT.lock().await = Some((reached_tx, resume_rx));
    Paused { reached, resume }
}

/// Wait here while a test holds this sign-in; return at once otherwise.
pub(crate) async fn reached() {
    let armed = NEXT.lock().await.take();
    let Some((reached, resume)) = armed else {
        return;
    };
    // A test that stopped waiting releases the sign-in either way.
    if reached.send(()).is_ok() && resume.await.is_err() {
        tracing::debug!("session commit pause released without a resume");
    }
}
