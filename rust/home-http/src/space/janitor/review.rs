//! A model handle is useful only for the observation and grant that produced
//! it. No model-supplied ID, revision or authorization data reaches a command.

use std::sync::atomic::Ordering;

use super::*;
use crate::ipc_client::{Descriptor, Observation, Revision};
use crate::space::{
    ControlState, RemoteTargetPolicy, validate_descriptor_value, validate_remote_value,
};

const REVIEW_MS: u64 = 30_000;

pub(super) struct Binding {
    target: String,
    revision: Revision,
    old_value: TypedValue,
    pub(super) grant_id: String,
}

impl Binding {
    pub(super) fn capture(
        descriptor: &Descriptor,
        observation: &Observation,
        policy: &RemoteTargetPolicy,
        control: &ControlState,
        principal: &str,
        now: u64,
        light: bool,
    ) -> Option<Self> {
        if descriptor.access != "read_write"
            || observation.quality != "confirmed"
            || observation.pending_command_id.is_some()
            || control.pending_targets.contains_key(&descriptor.target)
            || !validate_descriptor_value(&observation.value, descriptor)
            || policy.allowed_values.as_ref().is_some_and(Vec::is_empty)
        {
            return None;
        }
        match (descriptor.kind.as_str(), descriptor.unit.as_str()) {
            ("power", "boolean") if light => {}
            ("brightness", "percent")
            | ("color_temperature", "mired")
            | ("climate_mode", "symbol") => {}
            ("target_temperature", "tenths_c") if policy.min.is_some() && policy.max.is_some() => {}
            _ => return None,
        }
        let (grant, _) = control.command_authority(principal, &descriptor.target, None, now)?;
        Some(Self {
            target: descriptor.target.clone(),
            revision: observation.revision.clone(),
            old_value: observation.value.clone(),
            grant_id: grant.grant_id.clone(),
        })
    }
}

fn unchanged(replica: &Replica, target: &str, revision: &Revision, value: &TypedValue) -> bool {
    replica.observation(target).is_some_and(|row| {
        row.revision == *revision
            && row.value == *value
            && row.quality == "confirmed"
            && row.pending_command_id.is_none()
            && replica.device(&row.device_id).is_some_and(|d| d.available)
    })
}

impl Link {
    // Invalidate on the first change, even if a later delta restores the
    // original value or marks a temporarily unavailable device online.
    pub(in crate::space) fn observe(&mut self, replica: &Replica, now: u64) {
        self.reviews
            .retain(|_, review| review.observed(replica, now));
        if let Some(turn) = &mut self.turn {
            turn.targets.retain(|_, target| {
                unchanged(replica, &target.target, &target.revision, &target.old_value)
            });
            if matches!(&turn.finished, Some(Ok(Some(review))) if !review.observed(replica, now)) {
                turn.finished = Some(Err("unavailable".into()));
            }
        }
    }
}

pub(super) struct Review {
    command: SpaceCommandRequest,
    old_value: TypedValue,
    pub(super) grant_id: String,
    expires_utc_ms: u64,
    deadline: Instant,
    _expiry: oneshot::Sender<()>,
}

impl Review {
    pub(super) fn new(
        inner: &Arc<SpaceInner>,
        connection: u64,
        replica: &Replica,
        session: &SpaceSession,
        binding: Binding,
        value: TypedValue,
    ) -> Result<Self, String> {
        let now = inner.clock.now_ms();
        let deadline = Instant::now() + Duration::from_millis(REVIEW_MS);
        let review = Self {
            command: SpaceCommandRequest {
                command_id: Uuid::new_v4().to_string(),
                target: binding.target,
                expected_revision: binding.revision,
                expected_epoch: replica.epoch().to_owned(),
                value,
            },
            old_value: binding.old_value,
            grant_id: binding.grant_id,
            expires_utc_ms: now.saturating_add(REVIEW_MS),
            deadline,
            _expiry: expire_at(inner, connection, deadline),
        };
        if !review.authorized(inner, replica, session, now) {
            return Err("invalid".into());
        }
        Ok(review)
    }

    pub(super) fn expired(&self, now: u64) -> bool {
        now >= self.expires_utc_ms || Instant::now() >= self.deadline
    }

    fn observed(&self, replica: &Replica, now: u64) -> bool {
        let cmd = &self.command;
        !self.expired(now)
            && replica.is_ready()
            && replica.epoch() == cmd.expected_epoch
            && unchanged(
                replica,
                &cmd.target,
                &cmd.expected_revision,
                &self.old_value,
            )
    }

    pub(super) fn authorized(
        &self,
        inner: &SpaceInner,
        replica: &Replica,
        session: &SpaceSession,
        now: u64,
    ) -> bool {
        let cmd = &self.command;
        if !inner.remote_control_enabled.load(Ordering::SeqCst)
            || !self.observed(replica, now)
            || self.old_value == cmd.value
        {
            return false;
        }
        let Some(descriptor) = replica.descriptor(&cmd.target) else {
            return false;
        };
        if !context::valid_value(descriptor, &cmd.value) {
            return false;
        }
        if let (TypedValue::Int(value), Some(step)) = (&cmd.value, descriptor.step)
            && !value
                .abs_diff(descriptor.min.unwrap_or(0))
                .is_multiple_of(step as u64)
        {
            return false;
        }
        let control = inner.control.lock().expect("control lock");
        if control.pending_targets.contains_key(&cmd.target)
            || control
                .command_authority(
                    &session.identity.principal_id,
                    &cmd.target,
                    Some(&self.grant_id),
                    now,
                )
                .is_none()
        {
            return false;
        }
        let targets = inner.remote_targets.lock().expect("targets lock");
        targets
            .get(&cmd.target)
            .is_some_and(|policy| validate_remote_value(&cmd.value, descriptor, policy).is_ok())
    }

    pub(super) fn lines(&self, replica: &Replica) -> String {
        let cmd = &self.command;
        let field = replica
            .descriptor(&cmd.target)
            .expect("reviewed descriptor");
        let device = replica.device(&field.device_id).expect("reviewed device");
        let view = context::section(&field.kind);
        let proposal = json!({
            "type":"proposal", "proposal": {
                "command_id":cmd.command_id, "target":cmd.target, "name":device.name,
                "kind":field.kind, "unit":field.unit, "old_value":self.old_value,
                "value":cmd.value, "expected_epoch":cmd.expected_epoch,
                "expected_revision":cmd.expected_revision, "expires_utc_ms":self.expires_utc_ms
            }
        });
        let done = json!({"type":"done", "view":view});
        format!("{proposal}\n{done}\n")
    }
}

impl Link {
    // Called only inside submit_command's critical section. A different
    // session or ID cannot spend the original viewer's approval.
    pub(in crate::space) fn consume(
        &mut self,
        token: &str,
        id: &str,
        replica: &Replica,
        now: u64,
    ) -> Result<(SpaceCommandRequest, String), SpaceApiError> {
        let review = self.reviews.get(token).ok_or_else(stale_review)?;
        if review.command.command_id != id {
            return Err(stale_review());
        }
        let review = self.reviews.remove(token).expect("matched review");
        if !review.observed(replica, now) {
            return Err(stale_review());
        }
        Ok((review.command, review.grant_id))
    }
}
