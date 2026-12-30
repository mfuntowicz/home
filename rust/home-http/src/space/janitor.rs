//! A private, single-turn exchange on the authenticated board link. The HTTP
//! body owns the turn, not the WebSocket reader or the replication event hub.

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::sync::{Arc, MutexGuard};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode, header::CONTENT_TYPE};
use axum::response::Response;
use futures_util::stream;
use serde_json::json;
use tokio::sync::{Notify, oneshot, watch};
use tokio::time::{Instant, timeout_at};
use uuid::Uuid;

use super::{
    BoardLink, SpaceApiError, SpaceCommandRequest, SpaceInner, SpaceSession, SpaceState,
    Submission, json_response, read_json_body,
};
use crate::ipc_client::{StrictJson, TypedValue};
use crate::janitor::{self as wire, Reply};
use crate::replica::Replica;

mod context;
mod review;
use review::{Binding, Review};

const MAX_ANSWER: usize = 8 * 1024;
const MAX_DELTAS: usize = 256;
const TURN_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_REVIEWS: usize = 64;

#[derive(Default)]
pub(super) struct Rate(HashMap<String, VecDeque<u64>>);

impl Rate {
    fn admit(&mut self, principal: &str, now: u64) -> Result<(), SpaceApiError> {
        self.0.retain(|_, window| {
            while window
                .front()
                .is_some_and(|t| now.saturating_sub(*t) >= 60_000)
            {
                window.pop_front();
            }
            !window.is_empty()
        });
        let window = if let Some(window) = self.0.get_mut(principal) {
            window
        } else {
            if self.0.len() >= 64 {
                return Err(SpaceApiError::rate_limited("Too many questions."));
            }
            self.0.entry(principal.to_owned()).or_default()
        };
        if window.len() >= 12 {
            return Err(SpaceApiError::rate_limited("Too many questions."));
        }
        window.push_back(now);
        Ok(())
    }
}

pub(super) struct Link {
    ready: Arc<Notify>,
    cancel: Option<String>,
    turn: Option<Turn>,
    reviews: HashMap<String, Review>,
}

struct Turn {
    id: String,
    token: String,
    epoch: String,
    deadline: Instant,
    expires_ms: u64,
    request: Option<Vec<u8>>,
    targets: HashMap<String, Binding>,
    proposal: Option<(String, TypedValue)>,
    answer: VecDeque<String>,
    bytes: usize,
    chunks: usize,
    finished: Option<Result<Option<Review>, String>>,
    changed: watch::Sender<()>,
    _expiry: oneshot::Sender<()>,
}

impl Link {
    pub(super) fn new(ready: Arc<Notify>) -> Self {
        Self {
            ready,
            cancel: None,
            turn: None,
            reviews: HashMap::new(),
        }
    }

    fn cancel(&mut self) {
        if let Some(turn) = self.turn.take()
            && turn.request.is_none()
            && turn.finished.is_none()
        {
            // No subsequent ask can be transmitted ahead of this cancel.
            self.cancel = Some(turn.id);
            self.ready.notify_one();
        }
    }

    pub(super) fn invalidate(&mut self) {
        self.cancel();
        self.reviews.clear();
    }

    pub(super) fn revoke(&mut self, grant_id: &str) {
        self.reviews.retain(|_, review| review.grant_id != grant_id);
        if let Some(turn) = &mut self.turn {
            turn.targets.retain(|_, target| target.grant_id != grant_id);
            if matches!(&turn.finished, Some(Ok(Some(review))) if review.grant_id == grant_id) {
                turn.finished = Some(Err("unavailable".into()));
            }
        }
    }

    fn expire(&mut self, now: u64) {
        if self.turn.as_ref().is_some_and(|turn| turn.expired(now)) {
            self.cancel();
        } else if let Some(turn) = &mut self.turn
            && matches!(&turn.finished, Some(Ok(Some(review))) if review.expired(now))
        {
            turn.finished = Some(Err("unavailable".into()));
        }
        self.reviews.retain(|_, review| !review.expired(now));
    }
}

fn active(board: &mut Option<BoardLink>, connection: u64) -> Option<&mut Link> {
    board
        .as_mut()
        .filter(|b| b.id == connection)?
        .janitor
        .as_mut()
}

// A stalled model, WebSocket write, or never-polled response cannot pin the
// slot. Dropping the owner disarms its timer without retaining the session.
fn expire_at(inner: &Arc<SpaceInner>, connection: u64, deadline: Instant) -> oneshot::Sender<()> {
    let (tx, rx) = oneshot::channel();
    let state = Arc::downgrade(inner);
    tokio::spawn(async move {
        if timeout_at(deadline, rx).await.is_err()
            && let Some(inner) = state.upgrade()
        {
            let mut board = inner.board.lock().expect("board lock");
            if let Some(link) = active(&mut board, connection) {
                link.expire(inner.clock.now_ms());
            }
        }
    });
    tx
}

pub(super) fn session_fence<'a>(
    inner: &'a SpaceInner,
    token: &str,
) -> Result<MutexGuard<'a, HashMap<String, SpaceSession>>, SpaceApiError> {
    let sessions = inner.sessions.lock().expect("sessions lock");
    if sessions.get(token).is_some_and(|session| {
        session.is_current(inner.clock.now_ms(), inner.config.session_idle_ms)
    }) {
        Ok(sessions)
    } else {
        Err(SpaceApiError::unauthenticated(
            "Authentication is required.",
        ))
    }
}

pub(super) fn logout(inner: &SpaceInner, token: &str) {
    let mut board = inner.board.lock().expect("board lock");
    if let Some(link) = board.as_mut().and_then(|b| b.janitor.as_mut()) {
        link.reviews.remove(token);
        if link.turn.as_ref().is_some_and(|turn| turn.token == token) {
            link.cancel();
        }
    }
}

fn invalid() -> SpaceApiError {
    SpaceApiError::invalid_request("Request validation failed.")
}

fn unavailable() -> SpaceApiError {
    SpaceApiError::unavailable("Janitor is unavailable.")
}

pub(super) fn stale_review() -> SpaceApiError {
    SpaceApiError::conflict("This review is no longer available.")
}

async fn input(
    state: &SpaceState,
    headers: &HeaderMap,
    query: Option<String>,
    body: Body,
) -> Result<(SpaceSession, Vec<(String, StrictJson)>), SpaceApiError> {
    let session = state.authenticate_browser(headers)?;
    SpaceState::require_csrf(headers, &session)?;
    if query.is_some() {
        return Err(invalid());
    }
    let limit = state.inner.config.max_command_body_bytes.min(8192);
    let StrictJson::Object(fields) = read_json_body(headers, body, limit).await? else {
        return Err(invalid());
    };
    Ok((session, fields))
}

pub(super) async fn confirm(
    State(state): State<SpaceState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
    body: Body,
) -> Result<Response, SpaceApiError> {
    let (session, mut fields) = input(&state, &headers, query, body).await?;
    let Some((key, StrictJson::Str(id))) = fields.pop() else {
        return Err(invalid());
    };
    if !fields.is_empty() || key != "command_id" || !super::valid_id(&id) {
        return Err(invalid());
    }
    let result = state.submit_command(&session, Submission::Reviewed(id))?;
    Ok(json_response(StatusCode::ACCEPTED, &result))
}

pub(super) async fn ask(
    State(state): State<SpaceState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
    body: Body,
) -> Result<Response, SpaceApiError> {
    let (session, fields) = input(&state, &headers, query, body).await?;
    let mut question = None;
    let mut view = None;
    for (field, value) in fields {
        match (field.as_str(), value) {
            ("question", StrictJson::Str(s)) if wire::valid_question(&s) => {
                question = Some(s.trim().to_owned());
            }
            ("view", StrictJson::Str(s))
                if matches!(s.as_str(), "overview" | "lights" | "climate" | "network") =>
            {
                view = Some(s);
            }
            _ => return Err(invalid()),
        }
    }
    let reader = begin(
        &state.inner,
        session,
        question.ok_or_else(invalid)?,
        &view.ok_or_else(invalid)?,
    )?;
    let lines = stream::unfold(Some(reader), |reader| async move {
        let mut reader = reader?;
        let (line, terminal) = loop {
            if let Some(next) = reader.read() {
                break next;
            }
            // On link loss the sender disappears. Re-enter read to obtain a
            // sanitized terminal error, never a partial actionable response.
            let _ = reader.changed.changed().await;
        };
        Some((Ok::<_, Infallible>(line), (!terminal).then_some(reader)))
    });
    Response::builder()
        .header(CONTENT_TYPE, "application/x-ndjson; charset=utf-8")
        .header("x-accel-buffering", "no")
        .body(Body::from_stream(lines))
        .map_err(|_| SpaceApiError::internal())
}

fn begin(
    inner: &Arc<SpaceInner>,
    session: SpaceSession,
    question: String,
    view: &str,
) -> Result<Reader, SpaceApiError> {
    let mut board = inner.board.lock().expect("board lock");
    let board = board.as_mut().ok_or_else(unavailable)?;
    let link = board.janitor.as_mut().ok_or_else(unavailable)?;
    let replica = inner.replica.lock().expect("replica lock");
    if !replica.is_ready() {
        return Err(unavailable());
    }
    let sessions = session_fence(inner, &session.token)?;
    let now = inner.clock.now_ms();
    link.expire(now);
    if let Some(turn) = &link.turn {
        if sessions
            .get(&turn.token)
            .is_some_and(|s| s.is_current(now, inner.config.session_idle_ms))
        {
            return Err(SpaceApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "busy",
                "Janitor is busy.",
                true,
            ));
        }
        link.cancel();
    }
    let mut control = inner.control.lock().expect("control lock");
    control
        .rate
        .janitor
        .admit(&session.identity.principal_id, now)?;
    let (context, targets) = context::build(
        inner,
        &replica,
        &control,
        &board.history,
        &session,
        view,
        now,
    );
    drop(control);
    let id = Uuid::new_v4().to_string();
    let request = wire::Request::Ask {
        id: id.clone(),
        question,
        context,
    }
    .encode()
    .map_err(|_| unavailable())?;
    let (changed, rx) = watch::channel(());
    let deadline = Instant::now() + TURN_TIMEOUT;
    link.reviews.remove(&session.token);
    link.turn = Some(Turn {
        id: id.clone(),
        token: session.token,
        epoch: replica.epoch().to_owned(),
        deadline,
        expires_ms: now.saturating_add(TURN_TIMEOUT.as_millis() as u64),
        request: Some(request),
        targets,
        proposal: None,
        answer: VecDeque::new(),
        bytes: 0,
        chunks: 0,
        finished: None,
        changed,
        _expiry: expire_at(inner, board.id, deadline),
    });
    link.ready.notify_one();
    Ok(Reader {
        inner: inner.clone(),
        connection: board.id,
        id,
        deadline,
        changed: rx,
    })
}

pub(super) async fn notified(ready: Option<&Notify>) {
    match ready {
        Some(signal) => signal.notified().await,
        None => std::future::pending().await,
    }
}

pub(super) fn next_request(inner: &SpaceInner, connection: u64) -> Option<Vec<u8>> {
    let mut board = inner.board.lock().expect("board lock");
    let link = active(&mut board, connection)?;
    if let Some(id) = link.cancel.take() {
        if link.turn.is_some() {
            link.ready.notify_one();
        }
        return wire::Request::Cancel { id }.encode().ok();
    }
    let turn = link.turn.as_mut()?;
    let replica = inner.replica.lock().expect("replica lock");
    let Ok(_sessions) = turn.authorize(inner, &replica) else {
        link.cancel();
        return None;
    };
    turn.request.take()
}

impl Turn {
    fn expired(&self, now: u64) -> bool {
        now >= self.expires_ms || Instant::now() >= self.deadline
    }

    fn authorize<'a>(
        &self,
        inner: &'a SpaceInner,
        replica: &Replica,
    ) -> Result<MutexGuard<'a, HashMap<String, SpaceSession>>, SpaceApiError> {
        if self.expired(inner.clock.now_ms())
            || !replica.is_ready()
            || replica.epoch() != self.epoch
        {
            return Err(unavailable());
        }
        session_fence(inner, &self.token)
    }
}

pub(super) fn receive(inner: &Arc<SpaceInner>, connection: u64, bytes: &[u8]) {
    let reply = Reply::decode(bytes);
    // Only a unique top-level ID can tie a malformed reply to this turn.
    // Recover it solely to fail the turn, never to accept the payload.
    #[derive(serde::Deserialize)]
    struct Correlation<'a> {
        #[serde(borrow)]
        id: Cow<'a, str>,
    }
    let id = match &reply {
        Ok(reply) => Cow::Borrowed(reply.id()),
        Err(()) if bytes.len() <= 16 * 1024 => {
            let payload = bytes[wire::PREFIX.len()..].trim_ascii_start();
            // Serde also accepts positional arrays for structs.
            if !payload.starts_with(b"{") {
                return;
            }
            let Ok(frame) = serde_json::from_slice::<Correlation<'_>>(payload) else {
                return;
            };
            frame.id
        }
        Err(()) => return,
    };
    let mut board = inner.board.lock().expect("board lock");
    let Some(link) = active(&mut board, connection) else {
        return;
    };
    let Some(turn) = &mut link.turn else { return };
    if turn.request.is_some() || turn.finished.is_some() || id != turn.id {
        return;
    }
    let replica = inner.replica.lock().expect("replica lock");
    let Ok(sessions) = turn.authorize(inner, &replica) else {
        link.cancel();
        return;
    };
    match reply {
        Ok(Reply::Delta { text, .. })
            if turn.proposal.is_none()
                && turn.chunks < MAX_DELTAS
                && turn.bytes + text.len() <= MAX_ANSWER =>
        {
            turn.bytes += text.len();
            turn.chunks += 1;
            turn.answer.push_back(text);
        }
        Ok(Reply::Proposal { target, value, .. }) if turn.proposal.is_none() => {
            turn.proposal = Some((target, value));
            return;
        }
        Ok(Reply::Done { .. }) => {
            let result = turn.proposal.take().map(|(target, value)| {
                let binding = turn
                    .targets
                    .remove(&target)
                    .ok_or_else(|| "invalid".to_owned())?;
                Review::new(
                    inner,
                    connection,
                    &replica,
                    &sessions[&turn.token],
                    binding,
                    value,
                )
            });
            turn.finished = Some(result.transpose());
        }
        Ok(Reply::Error { code, .. }) => turn.finished = Some(Err(code)),
        _ => {
            turn.finished = Some(Err("invalid".into()));
            link.cancel = Some(turn.id.clone());
            link.ready.notify_one();
        }
    }
    turn.changed.send_replace(());
}

struct Reader {
    inner: Arc<SpaceInner>,
    connection: u64,
    id: String,
    deadline: Instant,
    changed: watch::Receiver<()>,
}

fn error(code: &str) -> (String, bool) {
    (
        json!({"type":"error", "code":code}).to_string() + "\n",
        true,
    )
}

impl Reader {
    // Fence every publication, including text buffered before a logout or gap.
    fn read(&self) -> Option<(String, bool)> {
        let mut board = self.inner.board.lock().expect("board lock");
        let Some(link) = active(&mut board, self.connection) else {
            return Some(error("unavailable"));
        };
        let Some(turn) = link.turn.as_mut().filter(|turn| turn.id == self.id) else {
            return Some(error(if Instant::now() >= self.deadline {
                "timeout"
            } else {
                "unavailable"
            }));
        };
        let replica = self.inner.replica.lock().expect("replica lock");
        let Ok(sessions) = turn.authorize(&self.inner, &replica) else {
            let code = if turn.expired(self.inner.clock.now_ms()) {
                "timeout"
            } else {
                "unavailable"
            };
            link.cancel();
            return Some(error(code));
        };
        if let Some(text) = turn.answer.pop_front() {
            return Some((
                json!({"type":"delta", "text":text}).to_string() + "\n",
                false,
            ));
        }
        let result = turn.finished.take()?;
        let token = link.turn.take()?.token;
        let review = match result {
            Err(code) => return Some(error(&code)),
            Ok(None) => return Some(("{\"type\":\"done\"}\n".to_owned(), true)),
            Ok(Some(review)) => review,
        };
        let now = self.inner.clock.now_ms();
        link.expire(now);
        if link.reviews.len() >= MAX_REVIEWS
            || !review.authorized(&self.inner, &replica, &sessions[&token], now)
        {
            return Some(error("unavailable"));
        }
        // Both lines travel together. No proposal is exposed on a partial,
        // malformed or cancelled completion.
        let lines = review.lines(&replica);
        link.reviews.insert(token, review);
        Some((lines, true))
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        let mut board = self.inner.board.lock().expect("board lock");
        if let Some(link) = active(&mut board, self.connection)
            && link.turn.as_ref().is_some_and(|turn| turn.id == self.id)
        {
            link.cancel();
        }
    }
}
