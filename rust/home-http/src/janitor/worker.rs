//! One stateless Chat Completions exchange on the dedicated systemd socket.

use std::fs::symlink_metadata;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Component, Path, PathBuf};

use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::mpsc::Sender;

use super::{Reply, Request};
use crate::ipc_client::TypedValue;

const MAX_LINE: usize = 16 * 1024;
const MAX_TEXT: usize = 8 * 1024;
const MAX_DELTAS: usize = 256;

async fn connect(path: &Path, test_endpoint: bool) -> Result<UnixStream, &'static str> {
    // Never follow a link, including in an ancestor. In production the socket
    // must also live under directories only root can replace entries in.
    let mut parent = PathBuf::new();
    for component in path.parent().ok_or("unavailable")?.components() {
        if component == Component::ParentDir {
            return Err("unavailable");
        }
        parent.push(component);
        let dir = symlink_metadata(&parent).map_err(|_| "unavailable")?;
        if !dir.is_dir() || (!test_endpoint && (dir.uid() != 0 || dir.mode() & 0o022 != 0)) {
            return Err("unavailable");
        }
    }
    // SO_PEERCRED on a socket pair gives our effective UID and primary GID.
    // The installed unit runs with Group=home-http-connect.
    let me = UnixStream::pair()
        .and_then(|(stream, _)| stream.peer_cred())
        .map_err(|_| "unavailable")?;
    let owner = if test_endpoint { me.uid() } else { 0 };
    let socket = symlink_metadata(path).map_err(|_| "unavailable")?;
    if !socket.file_type().is_socket()
        || socket.nlink() != 1
        || socket.uid() != owner
        || socket.gid() != me.gid()
        || socket.mode() & 0o7777 != 0o660
    {
        return Err("unavailable");
    }
    let stream = UnixStream::connect(path).await.map_err(|_| "unavailable")?;
    // The peer is the socket activator, not the unprivileged acceptor.
    if stream.peer_cred().map_err(|_| "unavailable")?.uid() != owner {
        return Err("unavailable");
    }
    Ok(stream)
}

#[derive(Serialize)]
struct Chat<'a> {
    model: &'static str,
    messages: [Message<'a>; 2],
    stream: bool,
}

#[derive(Serialize)]
struct Message<'a> {
    role: &'static str,
    content: &'a str,
}

fn prompt(context: &str, question: &str) -> Result<Vec<u8>, &'static str> {
    let chat = Chat {
        model: "lfm3-omni",
        messages: [
            Message {
                role: "system",
                content: context,
            },
            Message {
                role: "user",
                content: question,
            },
        ],
        stream: true,
    };
    let mut bytes = serde_json::to_vec(&chat).map_err(|_| "invalid")?;
    if bytes.len() >= MAX_LINE {
        return Err("invalid");
    }
    bytes.push(b'\n');
    Ok(bytes)
}

// Serde structs otherwise accept positional arrays as well as JSON objects.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Fields<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Fields<T> {
            type Value = Object<T>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }
        deserializer.deserialize_map(Fields(std::marker::PhantomData))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Chunk<'a> {
    object: &'a str,
    choices: [Object<Choice>; 1],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Choice {
    index: u8,
    delta: Object<Delta>,
    // Required even when null.
    #[serde(deserialize_with = "Option::deserialize")]
    finish_reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Delta {
    Text { content: String },
    Tool { tool_calls: [Object<Call>; 1] },
    End {},
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    index: u8,
    id: String,
    r#type: String,
    function: Object<Function>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Function {
    name: String,
    arguments: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Action {
    target: String,
    #[serde(deserialize_with = "super::deserialize_value")]
    value: TypedValue,
}

fn action(call: Call, context: &str) -> Result<Action, &'static str> {
    let Object(function) = call.function;
    if call.index != 0
        || call.id != "call_0"
        || call.r#type != "function"
        || function.name != "propose_action"
    {
        return Err("invalid");
    }
    let Object(action): Object<Action> =
        serde_json::from_str(&function.arguments).map_err(|_| "invalid")?;
    // Bind the worker's temporary handle to this turn, never to a raw ID.
    #[derive(Deserialize)]
    struct Context<'a> {
        #[serde(borrow)]
        facts: Vec<Fact<'a>>,
    }
    #[derive(Deserialize)]
    struct Fact<'a> {
        target: &'a str,
        writable: bool,
    }
    let number = action.target.strip_prefix('t').ok_or("invalid")?;
    if number.is_empty()
        || number.len() > 1 && number.starts_with('0')
        || !number.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("invalid");
    }
    let context: Context<'_> = serde_json::from_str(context).map_err(|_| "invalid")?;
    let mut matches = context
        .facts
        .iter()
        .filter(|fact| fact.target == action.target);
    if !matches.next().is_some_and(|fact| fact.writable) || matches.next().is_some() {
        return Err("invalid");
    }
    Ok(action)
}

async fn event<'a>(
    reader: &mut BufReader<UnixStream>,
    line: &'a mut Vec<u8>,
) -> Result<&'a [u8], &'static str> {
    line.clear();
    reader
        .take(MAX_LINE as u64)
        .read_until(b'\n', line)
        .await
        .map_err(|_| "unavailable")?;
    let data = line
        .strip_prefix(b"data: ")
        .and_then(|bytes| bytes.strip_suffix(b"\n"))
        .ok_or("invalid")?;
    if reader.read_u8().await.map_err(|_| "unavailable")? != b'\n' {
        return Err("invalid");
    }
    Ok(data)
}

pub(crate) async fn complete(
    path: &Path,
    test_endpoint: bool,
    request: Request,
    replies: Sender<Reply>,
) -> Result<(), &'static str> {
    let Request::Ask {
        id,
        question,
        context,
    } = request
    else {
        return Err("invalid");
    };
    let mut stream = {
        let bytes = prompt(&context, &question)?;
        let mut stream = connect(path, test_endpoint).await?;
        stream.write_all(&bytes).await.map_err(|_| "unavailable")?;
        BufReader::new(stream)
    };
    let mut line = Vec::new();
    let mut chunks = 0;
    let mut total = 0;
    let mut proposal = None;
    loop {
        let data = event(&mut stream, &mut line).await?;
        let Object(chunk): Object<Chunk<'_>> =
            serde_json::from_slice(data).map_err(|_| "invalid")?;
        let [Object(choice)] = chunk.choices;
        if chunk.object != "chat.completion.chunk" || choice.index != 0 {
            return Err("invalid");
        }
        match (choice.delta.0, choice.finish_reason.as_deref()) {
            (Delta::Text { content }, None) if proposal.is_none() => {
                chunks += 1;
                total += content.len();
                if content.is_empty() || chunks > MAX_DELTAS || total > MAX_TEXT {
                    return Err("invalid");
                }
                replies
                    .send(Reply::Delta {
                        id: id.clone(),
                        text: content,
                    })
                    .await
                    .map_err(|_| "unavailable")?;
            }
            (
                Delta::Tool {
                    tool_calls: [Object(call)],
                },
                None,
            ) if proposal.is_none() => {
                proposal = Some(action(call, &context)?);
            }
            (Delta::End {}, Some("stop")) if proposal.is_none() && chunks != 0 => break,
            (Delta::End {}, Some("tool_calls")) if proposal.is_some() => break,
            _ => return Err("invalid"),
        }
    }
    // [DONE] terminates the exchange, independently of when the peer closes.
    if event(&mut stream, &mut line).await? != b"[DONE]" {
        return Err("invalid");
    }
    if let Some(Action { target, value }) = proposal {
        replies
            .send(Reply::Proposal {
                id: id.clone(),
                target,
                value,
            })
            .await
            .map_err(|_| "unavailable")?;
    }
    replies
        .send(Reply::Done { id })
        .await
        .map_err(|_| "unavailable")
}
