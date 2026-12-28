use home_http::{ipc_client, replication};

mod support;

use replication::{
    Direction, MAX_COMMAND_FRAME_BYTES, MAX_FRAME_BYTES, ReplicationBody, ReplicationFrame,
    ReplicationKind, encode_frame, parse_frame, parse_frame_for_direction,
};
use serde_json::Value;
use support::{fixture_names, read_fixture, validate_with_schema};

#[test]
fn all_valid_replication_fixtures_parse_and_round_trip() {
    let names = fixture_names("replication/valid");
    assert!(!names.is_empty());
    for name in names {
        let path = format!("replication/valid/{name}");
        let bytes = read_fixture(&path);
        let frame = parse_frame(&bytes).unwrap_or_else(|err| panic!("{path}: {err}"));
        let json: Value = serde_json::from_slice(&bytes).expect("fixture json");
        validate_with_schema("replication-frame.schema.json", &json).expect("schema");
        let encoded = encode_frame(&frame).expect("encode");
        let reparsed = parse_frame(&encoded).expect("reparse");
        assert_eq!(frame, reparsed, "{path}");
        let round: Value = serde_json::from_slice(&encoded).expect("encoded json");
        validate_with_schema("replication-frame.schema.json", &round).expect("schema roundtrip");
    }
}

#[test]
fn all_invalid_replication_fixtures_are_rejected() {
    let names = fixture_names("replication/invalid");
    assert!(!names.is_empty());
    for name in names {
        let path = format!("replication/invalid/{name}");
        let bytes = read_fixture(&path);
        let error = parse_frame(&bytes).expect_err(&path);
        // A JSON object has already lost duplicate keys by the time a schema sees it.
        if !matches!(error, replication::ReplicationError::DuplicateKey) {
            let value: Value = serde_json::from_slice(&bytes).expect("fixture JSON");
            assert!(
                validate_with_schema("replication-frame.schema.json", &value).is_err(),
                "schema must reject {path}"
            );
        }
    }
}

#[test]
fn duplicate_keys_and_unknown_fields_are_rejected() {
    let duplicate = br#"{"v":1,"kind":"ack","request_id":"r","body":{"epoch":"e","revision":"1"},"request_id":"r2"}"#;
    assert!(parse_frame(duplicate).is_err());
    let unknown = br#"{"v":1,"kind":"ack","request_id":"r","body":{"epoch":"e","revision":"1","extra":true}}"#;
    assert!(parse_frame(unknown).is_err());
    let fractional = br#"{"v":1,"kind":"delta","request_id":"r","body":{"epoch":"e","revision":"1","changes":[{"type":"observation","device_id":"d","target":"t","value":21.5,"quality":"confirmed","observed_utc_ms":0,"revision":"1"}]}}"#;
    assert!(parse_frame(fractional).is_err());
    let resync_missing = br#"{"v":1,"kind":"resync","request_id":"r","body":{"reason":"gap"}}"#;
    assert!(parse_frame(resync_missing).is_err());
    let resync_null = br#"{"v":1,"kind":"resync","request_id":"r","body":{"reason":"gap","last_epoch":null,"last_revision":null}}"#;
    assert!(parse_frame(resync_null).is_ok());
    for fields in [
        r#""last_epoch":null"#,
        r#""last_revision":null"#,
        r#""last_epoch":"e","last_revision":null"#,
        r#""last_epoch":null,"last_revision":"1""#,
    ] {
        let invalid = format!(
            r#"{{"v":1,"kind":"resync","request_id":"r","body":{{"reason":"gap",{fields}}}}}"#
        );
        assert!(parse_frame(invalid.as_bytes()).is_err());
    }
}

#[test]
fn snapshot_and_delta_require_owning_device_ids() {
    for (name, field) in [
        ("snapshot_part", "descriptors"),
        ("snapshot_part", "observations"),
        ("delta", "changes"),
    ] {
        let bytes = read_fixture(&format!("replication/valid/{name}.json"));
        let mut frame: Value = serde_json::from_slice(&bytes).unwrap();
        let item = frame["body"][field]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|item| item.get("target").is_some())
            .expect("projected capability");
        assert!(item.as_object_mut().unwrap().remove("device_id").is_some());
        assert!(
            parse_frame(&serde_json::to_vec(&frame).unwrap()).is_err(),
            "{field}"
        );
    }
}

#[test]
fn direction_rules_follow_schema_contract() {
    let hello = parse_frame(&read_fixture("replication/valid/hello.json")).unwrap();
    assert!(hello.validate_direction(Direction::BoardToSpace).is_ok());
    assert!(hello.validate_direction(Direction::SpaceToBoard).is_err());

    let command = parse_frame(&read_fixture("replication/valid/command.json")).unwrap();
    assert!(command.validate_direction(Direction::SpaceToBoard).is_ok());
    assert!(command.validate_direction(Direction::BoardToSpace).is_err());

    let ack = parse_frame(&read_fixture("replication/valid/ack.json")).unwrap();
    assert!(ack.validate_direction(Direction::SpaceToBoard).is_ok());
    assert!(ack.validate_direction(Direction::BoardToSpace).is_err());

    let heartbeat = parse_frame(&read_fixture("replication/valid/heartbeat.json")).unwrap();
    assert!(
        heartbeat
            .validate_direction(Direction::BoardToSpace)
            .is_ok()
    );
    assert!(
        heartbeat
            .validate_direction(Direction::SpaceToBoard)
            .is_ok()
    );

    let assertion = parse_frame(&read_fixture("replication/valid/authorize.json")).unwrap();
    assert!(
        assertion
            .validate_direction(Direction::SpaceToBoard)
            .is_ok()
    );
    assert!(
        assertion
            .validate_direction(Direction::BoardToSpace)
            .is_err()
    );
    assert!(
        parse_frame_for_direction(
            &read_fixture("replication/valid/authorize.json"),
            Direction::BoardToSpace
        )
        .is_err()
    );

    let grant = br#"{"v":1,"kind":"authorize","request_id":"r","body":{"phase":"grant","grant_id":"00000000000000000000000000000001","principal_id":"p","policy_version":"v1","scope":["t"],"expires_utc_ms":10,"freshness_token":"00000000000000000000000000000002","freshness_expires_utc_ms":20}}"#;
    let grant = parse_frame(grant).expect("grant");
    assert!(grant.validate_direction(Direction::BoardToSpace).is_ok());
    assert!(grant.validate_direction(Direction::SpaceToBoard).is_err());

    let revoked = br#"{"v":1,"kind":"authorize","request_id":"r","body":{"phase":"revoked","grant_id":"00000000000000000000000000000001","reason":"revoked"}}"#;
    let revoked = parse_frame(revoked).expect("revoked");
    assert!(revoked.validate_direction(Direction::BoardToSpace).is_ok());
    assert!(revoked.validate_direction(Direction::SpaceToBoard).is_err());
    let resync = br#"{"v":1,"kind":"resync","request_id":"r","body":{"reason":"stale_epoch","last_epoch":"old","last_revision":"3"}}"#;
    assert!(parse_frame_for_direction(resync, Direction::SpaceToBoard).is_ok());
    assert!(parse_frame_for_direction(resync, Direction::BoardToSpace).is_err());
}

#[test]
fn remote_hex_identifiers_are_enforced_on_encode() {
    let grant = ReplicationFrame::new(
        "grant",
        ReplicationBody::Authorize(replication::AuthorizeBody::Grant {
            grant_id: "grant-1".into(),
            principal_id: "local-owner".into(),
            policy_version: "1".into(),
            scope: vec!["dev-1/main/brightness".into()],
            expires_utc_ms: 10,
            freshness_token: "f".into(),
            freshness_expires_utc_ms: 20,
        }),
    );
    assert!(encode_frame(&grant).is_err());
    let command = ReplicationFrame::new(
        "command",
        ReplicationBody::Command(replication::CommandBody {
            grant_id: "1".repeat(32),
            freshness_token: "F".repeat(32),
            command_id: "cmd-1".into(),
            target: "dev-1/main/brightness".into(),
            value: ipc_client::TypedValue::Bool(true),
            expected_epoch: "boot-1".into(),
            expected_revision: ipc_client::Revision::parse("1").unwrap(),
        }),
    );
    assert!(encode_frame(&command).is_err());
}

#[test]
fn board_grants_round_trip_the_complete_remote_target_budget() {
    let mut grant = ReplicationFrame::new(
        "grant",
        ReplicationBody::Authorize(replication::AuthorizeBody::Grant {
            grant_id: "a".repeat(32),
            principal_id: "local-owner".into(),
            policy_version: "1".into(),
            scope: (0..256)
                .map(|id| format!("bridge-{id:03}/living-room/main/brightness"))
                .collect(),
            expires_utc_ms: 900_000,
            freshness_token: "b".repeat(32),
            freshness_expires_utc_ms: 10_000,
        }),
    );
    let bytes = encode_frame(&grant).unwrap();
    assert!(bytes.len() > MAX_COMMAND_FRAME_BYTES && bytes.len() <= MAX_FRAME_BYTES);
    assert_eq!(
        parse_frame_for_direction(&bytes, Direction::BoardToSpace).unwrap(),
        grant
    );
    let ReplicationBody::Authorize(replication::AuthorizeBody::Grant { scope, .. }) =
        &mut grant.body
    else {
        unreachable!()
    };
    scope.push("extra/main/power".into());
    assert!(encode_frame(&grant).is_err());
    assert!(parse_frame(&serde_json::to_vec(&grant).unwrap()).is_err());
}

#[test]
fn size_caps_separate_command_from_snapshot_budget() {
    let base_command = String::from_utf8(read_fixture("replication/valid/command.json")).unwrap();
    let padding = "x".repeat(MAX_COMMAND_FRAME_BYTES);
    let oversized_command = base_command.replace(
        "\"request_id\": \"repl-0008\"",
        &format!("\"request_id\": \"{}\"", "a".repeat(300)),
    );
    // That is not a valid id length; build an oversized body value string instead.
    let oversized_body = base_command.replace(
        "\"value\": \"heat\"",
        &format!("\"value\": \"{}\"", padding),
    );
    assert!(oversized_body.len() > MAX_COMMAND_FRAME_BYTES);
    assert!(oversized_body.len() < MAX_FRAME_BYTES);
    let err = parse_frame(oversized_body.as_bytes()).expect_err("oversized command");
    assert!(matches!(
        err,
        replication::ReplicationError::CommandTooLarge(_)
    ));

    let malformed = parse_frame(oversized_command.as_bytes());
    assert!(malformed.is_err());

    let mut huge = Vec::with_capacity(MAX_FRAME_BYTES + 16);
    huge.extend_from_slice(
        br#"{"v":1,"kind":"heartbeat","request_id":"r","body":{"sent_utc_ms":0,"epoch":""#,
    );
    huge.extend(std::iter::repeat_n(b'a', MAX_FRAME_BYTES));
    huge.extend_from_slice(br#""revision":"1"}}"#);
    assert!(matches!(
        parse_frame(&huge),
        Err(replication::ReplicationError::TooLarge(_))
    ));

    // A snapshot/general frame may exceed 8 KiB up to 256 KiB.
    let heartbeat = br#"{"v":1,"kind":"heartbeat","request_id":"r","body":{"sent_utc_ms":0,"epoch":"e","revision":"1"}}"#;
    let frame = parse_frame(heartbeat).unwrap();
    assert_eq!(frame.kind(), ReplicationKind::Heartbeat);
    let delta = format!(
        r#"{{"v":1,"kind":"delta","request_id":"r","body":{{"epoch":"e","revision":"1","changes":[{{"type":"observation","device_id":"d","target":"t","value":"{}","quality":"confirmed","observed_utc_ms":0,"revision":"1"}}]}}}}"#,
        "y".repeat(12_000)
    );
    assert!(delta.len() > MAX_COMMAND_FRAME_BYTES);
    let frame = parse_frame(delta.as_bytes()).expect("wide delta allowed under 256 KiB");
    assert!(matches!(frame.body, ReplicationBody::Delta(_)));
}

#[test]
fn epoch_must_be_nonempty_and_values_are_typed() {
    let empty_epoch =
        br#"{"v":1,"kind":"ack","request_id":"r","body":{"epoch":"","revision":"1"}}"#;
    assert!(parse_frame(empty_epoch).is_err());
    let bool_target = br#"{"v":1,"kind":"command","request_id":"r","body":{"grant_id":"00000000000000000000000000000001","freshness_token":"00000000000000000000000000000002","command_id":"c","target":"t","value":true,"expected_epoch":"e","expected_revision":"1"}}"#;
    let frame = parse_frame(bool_target).expect("bool value");
    match frame.body {
        ReplicationBody::Command(body) => {
            assert_eq!(body.value, ipc_client::TypedValue::Bool(true))
        }
        _ => panic!("wrong body"),
    }
    let invalid_result =
        br#"{"v":1,"kind":"result","request_id":"r","body":{"command_id":"c","status":"bogus"}}"#;
    assert!(parse_frame(invalid_result).is_err());
}

#[test]
fn constructed_frames_validate_and_honor_command_cap() {
    use replication::{CommandBody, ResultBody};
    let frame = ReplicationFrame::new(
        "req-1",
        ReplicationBody::Command(CommandBody {
            grant_id: "00000000000000000000000000000001".to_string(),
            freshness_token: "00000000000000000000000000000002".to_string(),
            command_id: "c".to_string(),
            target: "t".to_string(),
            value: ipc_client::TypedValue::Str("heat".to_string()),
            expected_epoch: "e".to_string(),
            expected_revision: ipc_client::Revision::parse("1").unwrap(),
        }),
    );
    let bytes = encode_frame(&frame).expect("encode command");
    assert!(bytes.len() <= MAX_COMMAND_FRAME_BYTES);
    let result = ReplicationFrame::new(
        "req-2",
        ReplicationBody::Result(ResultBody {
            command_id: "c".to_string(),
            status: "confirmed".to_string(),
        }),
    );
    let bytes = encode_frame(&result).expect("encode result");
    assert!(parse_frame(&bytes).is_ok());
}
