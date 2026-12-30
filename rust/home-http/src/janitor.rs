//! Optional, directional messages on the authenticated board link. These are
//! neither replication frames nor IPC commands.

use std::collections::HashSet;

use axum::http::HeaderMap;
use serde::{Deserialize, Deserializer, Serialize};
use uuid::{Uuid, Variant};

use crate::ipc_client::{StrictJson, TypedValue, parse_strict_json};

pub(crate) mod worker;

pub(crate) const HEADER: &str = "x-home-janitor";
pub(crate) const PREFIX: &[u8] = b"HJ1\n";
const MAX_FRAME: usize = 16 * 1024;
const MAX_CONTEXT: usize = 8 * 1024;
const MAX_ANSWER: usize = 8 * 1024;

pub(crate) fn opted_in(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(HEADER).iter();
    values.next().is_some_and(|v| v.as_bytes() == b"1") && values.next().is_none()
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub(crate) enum Request {
    Ask {
        id: String,
        question: String,
        context: String,
    },
    Cancel {
        id: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub(crate) enum Reply {
    Delta {
        id: String,
        text: String,
    },
    Proposal {
        id: String,
        target: String,
        #[serde(deserialize_with = "deserialize_value")]
        value: TypedValue,
    },
    Done {
        id: String,
    },
    Error {
        id: String,
        code: String,
    },
}

fn valid_id(id: &str) -> bool {
    id.len() == 36
        && Uuid::try_parse(id)
            .is_ok_and(|uuid| uuid.get_version_num() == 4 && uuid.get_variant() == Variant::RFC4122)
}

fn valid_target(target: &str) -> bool {
    let Some(index) = target.strip_prefix('t') else {
        return false;
    };
    (1..=3).contains(&index.len())
        && (index.len() == 1 || !index.starts_with('0'))
        && index.bytes().all(|b| b.is_ascii_digit())
}

fn printable(c: char) -> bool {
    !c.is_control()
        && !matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

pub(crate) fn valid_question(question: &str) -> bool {
    let trimmed = question.trim();
    !trimmed.is_empty()
        && trimmed.chars().count() <= 400
        && question.chars().all(|c| c == '\n' || printable(c))
        && !trimmed
            .lines()
            .any(|line| line.trim_start().starts_with('/'))
}

// Context is itself JSON inside a string. Check its keys after unescaping;
// treating it as arbitrary system text would bypass the outer schema.
fn valid_context(context: &str) -> bool {
    if context.len() > MAX_CONTEXT {
        return false;
    }
    let Ok(StrictJson::Object(fields)) = parse_strict_json(context.as_bytes()) else {
        return false;
    };
    fields.len() == 2
        && fields
            .iter()
            .all(|(key, value)| match (key.as_str(), value) {
                ("view", StrictJson::Str(view)) => {
                    matches!(view.as_str(), "overview" | "lights" | "climate" | "network")
                }
                ("facts", StrictJson::Array(facts)) => valid_facts(facts),
                _ => false,
            })
}

fn valid_facts(facts: &[StrictJson]) -> bool {
    let mut handles = HashSet::new();
    facts.iter().all(|fact| {
        let StrictJson::Object(fields) = fact else {
            return false;
        };
        fields.len() == 7
            && fields
                .iter()
                .all(|(key, value)| match (key.as_str(), value) {
                    ("target", StrictJson::Str(handle)) => {
                        valid_target(handle) && handles.insert(handle)
                    }
                    ("name" | "kind" | "unit" | "quality" | "value", StrictJson::Str(s)) => {
                        s.chars().all(printable)
                    }
                    ("value", StrictJson::Int(_) | StrictJson::Bool(_) | StrictJson::Null)
                    | ("writable", StrictJson::Bool(_)) => true,
                    _ => false,
                })
    })
}

fn valid_scalar(value: &TypedValue) -> bool {
    match value {
        TypedValue::Bool(_) | TypedValue::Int(_) => true,
        TypedValue::Str(s) => {
            !s.is_empty() && s.len() <= crate::replication::MAX_ID_LEN && s.chars().all(printable)
        }
        TypedValue::Null | TypedValue::Rgb(_) => false,
    }
}

pub(super) fn deserialize_value<'de, D: Deserializer<'de>>(d: D) -> Result<TypedValue, D::Error> {
    TypedValue::parse(StrictJson::deserialize(d)?)
        .ok()
        .filter(valid_scalar)
        .ok_or_else(|| serde::de::Error::custom("invalid Janitor scalar"))
}

fn encode(message: &impl Serialize) -> Result<Vec<u8>, ()> {
    let mut bytes = Vec::with_capacity(128);
    bytes.extend_from_slice(PREFIX);
    serde_json::to_writer(&mut bytes, message).map_err(|_| ())?;
    (bytes.len() <= MAX_FRAME).then_some(bytes).ok_or(())
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, ()> {
    if bytes.len() > MAX_FRAME {
        return Err(());
    }
    let json = bytes.strip_prefix(PREFIX).ok_or(())?;
    // Serde also supports positional sequences for some tagged types. Only
    // accept a JSON object and deserialize directly so no key can be collapsed.
    if !json.starts_with(b"{") || !json.ends_with(b"}") {
        return Err(());
    }
    serde_json::from_slice(json).map_err(|_| ())
}

impl Request {
    pub(crate) fn id(&self) -> &str {
        match self {
            Self::Ask { id, .. } | Self::Cancel { id } => id,
        }
    }

    fn validate(&self) -> Result<(), ()> {
        if !valid_id(self.id()) {
            return Err(());
        }
        if let Self::Ask {
            question, context, ..
        } = self
            && (question != question.trim() || !valid_question(question) || !valid_context(context))
        {
            return Err(());
        }
        Ok(())
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>, ()> {
        self.validate()?;
        encode(self)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, ()> {
        let request: Self = decode(bytes)?;
        request.validate()?;
        Ok(request)
    }
}

impl Reply {
    pub(crate) fn id(&self) -> &str {
        match self {
            Self::Delta { id, .. }
            | Self::Proposal { id, .. }
            | Self::Done { id }
            | Self::Error { id, .. } => id,
        }
    }

    fn validate(&self) -> Result<(), ()> {
        if !valid_id(self.id()) {
            return Err(());
        }
        let valid = match self {
            Self::Delta { text, .. } => {
                !text.is_empty()
                    && text.len() <= MAX_ANSWER
                    && text
                        .chars()
                        .all(|c| matches!(c, '\n' | '\t') || printable(c))
            }
            Self::Proposal { target, value, .. } => valid_target(target) && valid_scalar(value),
            Self::Done { .. } => true,
            Self::Error { code, .. } => {
                matches!(
                    code.as_str(),
                    "busy" | "unavailable" | "timeout" | "invalid"
                )
            }
        };
        valid.then_some(()).ok_or(())
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>, ()> {
        self.validate()?;
        encode(self)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, ()> {
        let reply: Self = decode(bytes)?;
        reply.validate()?;
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "50600a68-2d53-4807-a482-69297b532185";

    #[test]
    fn messages_are_directional_and_unambiguous() {
        let cancel = Request::Cancel { id: ID.into() }.encode().unwrap();
        let done = Reply::Done { id: ID.into() }.encode().unwrap();
        assert!(Reply::decode(&cancel).is_err());
        assert!(Request::decode(&done).is_err());
        assert!(Request::decode(&cancel[PREFIX.len()..]).is_err());
        for fields in [
            r#""type":"done","ty\u0070e":"done""#,
            r#""type":"done","i\u0064":"50600a68-2d53-4807-a482-69297b532185""#,
            r#""type":"done","command":"apply""#,
            r#""type":"proposal","target":"t0","value":false,"value":true"#,
            r#""type":"proposal","target":"t00","value":true"#,
            r#""type":"proposal","target":"t0","value":[1,2,3]"#,
            r#""type":"proposal","target":"t0","value":1.0"#,
        ] {
            let frame = format!("HJ1\n{{\"id\":\"{ID}\",{fields}}}");
            assert!(Reply::decode(frame.as_bytes()).is_err());
        }
        let array = format!("HJ1\n[\"done\",\"{ID}\"]");
        assert!(Reply::decode(array.as_bytes()).is_err());
        let duplicate = r#"{"view":"lights","facts":[],"facts":[]}"#;
        let ask = serde_json::json!({"type":"ask","id":ID,"question":"Why?","context":duplicate});
        assert!(Request::decode(format!("HJ1\n{ask}").as_bytes()).is_err());
    }

    #[test]
    fn correlation_requires_both_version_and_variant() {
        for id in [
            "50600a68-2d53-7807-a482-69297b532185",
            "50600a68-2d53-4807-c482-69297b532185",
        ] {
            let cancel = format!("HJ1\n{{\"type\":\"cancel\",\"id\":\"{id}\"}}");
            assert!(Request::decode(cancel.as_bytes()).is_err());
        }
    }

    #[test]
    fn questions_count_scalars_but_frames_count_escaped_bytes_including_prefix() {
        assert!(valid_question(&"é".repeat(400)));
        assert!(!valid_question(&"é".repeat(401)));
        assert!(!valid_question("What?\n /tools-v1"));
        let delta = |text| Reply::Delta {
            id: ID.into(),
            text,
        };
        let overhead = delta("x".into()).encode().unwrap().len() - 1;
        let escaped = 16 * 1024 - overhead;
        let text = "\"".repeat(escaped / 2) + &"x".repeat(escaped % 2);
        let mut frame = delta(text.clone()).encode().unwrap();
        assert_eq!(frame.len(), 16 * 1024);
        assert!(matches!(Reply::decode(&frame), Ok(Reply::Delta { text: s, .. }) if s == text));
        frame.insert(PREFIX.len() + 1, b' ');
        assert!(Reply::decode(&frame).is_err());
        assert!(delta(text + "x").encode().is_err());
        assert!(delta("é".repeat(4097)).encode().is_err());
    }
}
