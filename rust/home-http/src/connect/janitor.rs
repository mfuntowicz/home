//! A single cancellable worker call scoped to one negotiated WSS session.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::future::BoxFuture;
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout_at};
use tokio_tungstenite::tungstenite::Message;

use super::ConnectConfig;
use crate::janitor::{Reply, Request, worker};

// Keep the slot occupied through delivery of the terminal reply. Cancellation
// invalidates even the chunks already waiting for the WSS writer.
type Active = Arc<Mutex<Option<String>>>;

struct Link<'a> {
    path: &'a Path,
    test_endpoint: bool,
    active: Active,
    replies: mpsc::Sender<Reply>,
}

#[derive(Default)]
pub(super) struct Questions<'a> {
    link: Option<Link<'a>>,
    work: Option<BoxFuture<'a, ()>>,
}

pub(super) struct Replies {
    active: Active,
    receiver: mpsc::Receiver<Reply>,
}

pub(super) fn link(config: &ConnectConfig, negotiated: bool) -> (Questions<'_>, Option<Replies>) {
    let Some(path) = config.janitor_socket.as_deref().filter(|_| negotiated) else {
        return (Questions::default(), None);
    };
    let (replies, receiver) = mpsc::channel(8);
    let active = Arc::new(Mutex::new(None));
    let link = Link {
        path,
        test_endpoint: config.allow_test_endpoint,
        active: active.clone(),
        replies,
    };
    (
        Questions {
            link: Some(link),
            work: None,
        },
        Some(Replies { active, receiver }),
    )
}

impl Questions<'_> {
    // Poll inference alongside each read/write, never instead of it. Neither
    // partial IPC writes nor worker reads restart when the other progresses.
    // Dropping the session drops the worker future and its Unix stream too.
    pub(super) async fn during<F: Future>(&mut self, io: F) -> F::Output {
        tokio::pin!(io);
        if let Some(work) = &mut self.work {
            tokio::select! {
                () = work => self.work = None,
                result = &mut io => return result,
            }
        }
        io.await
    }

    pub(super) async fn receive(&mut self, bytes: &[u8]) {
        let Some(link) = &self.link else { return };
        let Ok(request) = Request::decode(bytes) else {
            return;
        };
        let busy = {
            let mut active = link.active.lock().expect("Janitor slot");
            match request {
                Request::Cancel { id } => {
                    if active.as_ref() == Some(&id) {
                        *active = None;
                        self.work = None;
                    }
                    return;
                }
                Request::Ask { id, .. } if active.is_some() => {
                    // A replay must not terminate the original question.
                    if active.as_ref() == Some(&id) {
                        return;
                    }
                    id
                }
                ask @ Request::Ask { .. } => {
                    let id = ask.id().to_owned();
                    *active = Some(id.clone());
                    let deadline = Instant::now() + Duration::from_secs(110);
                    let replies = link.replies.clone();
                    let call =
                        worker::complete(link.path, link.test_endpoint, ask, replies.clone());
                    self.work = Some(Box::pin(async move {
                        let result = timeout_at(deadline, call).await.unwrap_or(Err("timeout"));
                        if let Err(code) = result {
                            let _ = replies.send(error(id, code)).await;
                        }
                    }));
                    return;
                }
            }
        };
        let replies = link.replies.clone();
        let _ = self.during(replies.send(error(busy, "busy"))).await;
    }
}

fn error(id: String, code: &'static str) -> Reply {
    Reply::Error {
        id,
        code: code.into(),
    }
}

pub(super) async fn next(replies: &mut Option<Replies>) -> Message {
    if let Some(replies) = replies {
        while let Some(reply) = replies.receiver.recv().await {
            let mut active = replies.active.lock().expect("Janitor slot");
            let current = active.as_deref() == Some(reply.id());
            if !current && !matches!(&reply, Reply::Error { code, .. } if code == "busy") {
                continue;
            }
            let encoded = reply.encode();
            if current
                && (encoded.is_err() || matches!(reply, Reply::Done { .. } | Reply::Error { .. }))
            {
                *active = None;
            }
            if let Ok(bytes) =
                encoded.or_else(|()| error(reply.id().to_owned(), "invalid").encode())
            {
                return Message::binary(bytes);
            }
        }
    }
    std::future::pending().await
}
