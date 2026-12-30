mod support;

use home_http::{api, ipc_client};
use ipc_client::{
    CommandBody, Envelope, EnvelopeBody, EnvelopeKind, FrameError, Revision, TypedValue,
};
use serde_json::{Value, json};
use support::{fixture_json, fixture_names, read_fixture, validate_with_schema};

#[test]
fn all_valid_api_fixtures_match_their_schemas() {
    let names = fixture_names("api/valid");
    assert!(!names.is_empty(), "api valid fixtures are missing");
    for name in names {
        let path = format!("api/valid/{name}");
        let value = fixture_json(&path);
        let schema = if name == "command-request.json" {
            "command-request.schema.json"
        } else if name == "history-query.json" {
            "api-query.schema.json"
        } else if name.starts_with("error-") {
            "api-error.schema.json"
        } else if matches!(
            name.as_str(),
            "discovery-scan-request.json"
                | "setup-request.json"
                | "setup-step-request.json"
                | "ignore-request.json"
                | "locator-confirm-request.json"
                | "instance-patch-request.json"
                | "rule-put-request.json"
                | "rule-delete-request.json"
        ) {
            "api-requests.schema.json"
        } else {
            "api-responses.schema.json"
        };
        validate_with_schema(schema, &value)
            .unwrap_or_else(|err| panic!("{path} rejected by {schema}: {err}"));
    }
}

#[test]
fn all_valid_ipc_and_rules_fixtures_match_their_schemas() {
    let ipc_names = fixture_names("ipc/valid");
    assert!(!ipc_names.is_empty());
    for name in ipc_names {
        let value = fixture_json(&format!("ipc/valid/{name}"));
        validate_with_schema("ipc-envelope.schema.json", &value)
            .unwrap_or_else(|err| panic!("ipc/valid/{name}: {err}"));
    }
    let rule_names = fixture_names("rules/valid");
    assert!(!rule_names.is_empty());
    for name in rule_names {
        let value = fixture_json(&format!("rules/valid/{name}"));
        validate_with_schema("rules.schema.json", &value)
            .unwrap_or_else(|err| panic!("rules/valid/{name}: {err}"));
    }
}

#[test]
fn valid_request_fixtures_are_accepted_by_strict_validators() {
    assert!(
        api::parse_command_request_json(&read_fixture("api/valid/command-request.json")).is_ok()
    );
    assert!(
        api::parse_scan_request_json(&read_fixture("api/valid/discovery-scan-request.json"))
            .is_ok()
    );
    assert!(api::parse_setup_request_json(&read_fixture("api/valid/setup-request.json")).is_ok());
    assert!(
        api::parse_setup_step_request_json(&read_fixture("api/valid/setup-step-request.json"))
            .is_ok()
    );
    assert!(api::parse_ignore_request_json(&read_fixture("api/valid/ignore-request.json")).is_ok());
    let locator = fixture_json("api/valid/locator-confirm-request.json");
    let parsed = ipc_client::LocatorConfirmation::parse(
        ipc_client::parse_strict_json(&serde_json::to_vec(&locator).unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(serde_json::to_value(parsed).unwrap(), locator);
    assert!(
        api::parse_instance_patch_request_json(&read_fixture(
            "api/valid/instance-patch-request.json"
        ))
        .is_ok()
    );
    assert!(
        api::parse_rule_put_request_json(&read_fixture("api/valid/rule-put-request.json")).is_ok()
    );
    assert!(
        api::parse_rule_delete_request_json(&read_fixture("api/valid/rule-delete-request.json"))
            .is_ok()
    );
    assert!(api::parse_rule_json(&read_fixture("rules/valid/hall-evening.json")).is_ok());

    let query = fixture_json("api/valid/history-query.json");
    let query_string = format!(
        "capability={}&start_utc_ms={}&end_utc_ms={}&resolution={}&cursor={}",
        query["capability"].as_str().unwrap(),
        query["start_utc_ms"].as_i64().unwrap(),
        query["end_utc_ms"].as_i64().unwrap(),
        query["resolution"].as_str().unwrap(),
        query["cursor"].as_str().unwrap(),
    );
    let parsed = api::parse_history_query(Some(&query_string)).expect("history query fixture");
    assert_eq!(parsed.capability, query["capability"].as_str().unwrap());
    assert_eq!(parsed.start_utc_ms, query["start_utc_ms"].as_i64().unwrap());
    assert_eq!(parsed.end_utc_ms, query["end_utc_ms"].as_i64().unwrap());
    assert_eq!(parsed.resolution, "1m");
    assert_eq!(parsed.cursor.as_deref(), Some("cursor-1"));
}

#[test]
fn invalid_api_fixtures_are_rejected_by_strict_validators() {
    let command_invalid = [
        "duplicate-json-keys.json",
        "i64-overflow.json",
        "missing-required-field.json",
        "revision-as-number.json",
        "temperature-not-in-tenths.json",
        "unknown-command-field.json",
        "wrong-type.json",
    ];
    for name in command_invalid {
        let bytes = read_fixture(&format!("api/invalid/{name}"));
        let result = api::parse_command_request_json(&bytes);
        assert!(result.is_err(), "api/invalid/{name} must be rejected");
        match name {
            "duplicate-json-keys.json" => assert_eq!(result.unwrap_err(), FrameError::DuplicateKey),
            "temperature-not-in-tenths.json" => {
                assert_eq!(result.unwrap_err(), FrameError::NonIntegerNumber)
            }
            _ => {}
        }
    }
    let unknown_request = read_fixture("api/invalid/unknown-request-field.json");
    assert!(api::parse_ignore_request_json(&unknown_request).is_err());
    assert!(api::parse_scan_request_json(&unknown_request).is_err());
    for name in fixture_names("api/invalid") {
        if !name.starts_with("locator-confirm-") {
            continue;
        }
        let bytes = read_fixture(&format!("api/invalid/{name}"));
        let schema = if name == "locator-confirm-response-false.json" {
            "api-responses.schema.json"
        } else {
            let value = ipc_client::parse_strict_json(&bytes).unwrap();
            assert!(
                ipc_client::LocatorConfirmation::parse(value).is_err(),
                "{name}"
            );
            "api-requests.schema.json"
        };
        assert!(
            validate_with_schema(schema, &serde_json::from_slice(&bytes).unwrap()).is_err(),
            "{name}"
        );
    }
    for (kind, names) in [
        ("setup", ["setup-unknown-field", "setup-wrong-type"]),
        (
            "setup-step",
            ["setup-step-unknown-field", "setup-step-wrong-type"],
        ),
        ("ignore", ["unknown-request-field", "ignore-wrong-type"]),
        (
            "instance-patch",
            ["instance-patch-unknown-field", "instance-patch-wrong-type"],
        ),
        (
            "rule-put",
            ["rule-put-unknown-field", "rule-put-wrong-type"],
        ),
        (
            "rule-delete",
            ["rule-delete-unknown-field", "rule-delete-wrong-type"],
        ),
    ] {
        for name in names {
            let path = format!("api/invalid/{name}.json");
            let bytes = read_fixture(&path);
            let rejected = match kind {
                "setup" => api::parse_setup_request_json(&bytes).is_err(),
                "setup-step" => api::parse_setup_step_request_json(&bytes).is_err(),
                "ignore" => api::parse_ignore_request_json(&bytes).is_err(),
                "instance-patch" => api::parse_instance_patch_request_json(&bytes).is_err(),
                "rule-put" => api::parse_rule_put_request_json(&bytes).is_err(),
                "rule-delete" => api::parse_rule_delete_request_json(&bytes).is_err(),
                _ => unreachable!(),
            };
            assert!(rejected, "{path} must fail strict parsing");
            let value = serde_json::from_slice(&bytes).unwrap();
            assert!(
                validate_with_schema("api-requests.schema.json", &value).is_err(),
                "{path}"
            );
        }
    }
}

#[test]
fn valid_ipc_fixtures_round_trip_strictly() {
    for name in fixture_names("ipc/valid") {
        let bytes = read_fixture(&format!("ipc/valid/{name}"));
        let envelope =
            ipc_client::parse_frame(&bytes).unwrap_or_else(|err| panic!("ipc/valid/{name}: {err}"));
        let encoded = ipc_client::encode_frame(&envelope)
            .unwrap_or_else(|err| panic!("encode {name}: {err}"));
        if matches!(
            envelope.kind,
            EnvelopeKind::Commands
                | EnvelopeKind::Discovery
                | EnvelopeKind::Rules
                | EnvelopeKind::History
                | EnvelopeKind::Instances
        ) {
            assert_eq!(
                serde_json::from_slice::<Value>(&encoded[4..]).unwrap(),
                serde_json::from_slice::<Value>(&bytes).unwrap(),
                "wire fields lost from {name}",
            );
        }
        let reparsed = ipc_client::parse_frame(&encoded[4..])
            .unwrap_or_else(|err| panic!("reparse {name}: {err}"));
        assert_eq!(envelope, reparsed);
    }
}

#[test]
fn device_rename_bounds_the_alias_but_preserves_the_current_label() {
    let parse = |value: &Value| ipc_client::parse_frame(&serde_json::to_vec(value).unwrap());
    let invalid_name = fixture_json("ipc/invalid/instances-rename-device-invalid-name.json");
    assert!(validate_with_schema("ipc-envelope.schema.json", &invalid_name).is_err());
    let mut request = fixture_json("ipc/valid/instances-rename-device.json");
    for field in ["expected_epoch", "expected_name"] {
        let mut invalid = request.clone();
        invalid["body"][field] = json!("");
        assert!(parse(&invalid).is_err());
        invalid["body"].as_object_mut().unwrap().remove(field);
        assert!(parse(&invalid).is_err());
    }
    request["body"]["expected_name"] = json!("Vendor\nlabel");
    let receipt = fixture_json("ipc/valid/instances-renamed-device.json");
    for mut frame in [request, receipt] {
        frame["body"]["name"] = json!("\u{10400}".repeat(64));
        assert_eq!(serde_json::to_value(parse(&frame).unwrap()).unwrap(), frame);
        validate_with_schema("ipc-envelope.schema.json", &frame).unwrap();
        for (field, value) in [
            ("device_id", json!("A".repeat(32))),
            ("role", json!("owner")),
            ("name", json!("é".repeat(65))),
            ("name", json!("")),
            ("name", json!(" Lamp")),
            ("name", json!("Lamp ")),
            ("name", json!("A\u{85}B")),
            ("name", json!("A\u{61c}B")),
            ("name", json!("A\u{200f}B")),
            ("name", json!("A\u{2028}B")),
            ("name", json!("A\u{202e}B")),
            ("name", json!("A\u{2066}B")),
        ] {
            let mut invalid = frame.clone();
            invalid["body"][field] = value;
            assert!(parse(&invalid).is_err(), "{invalid:?}");
        }
    }
}

#[test]
fn history_rows_bound_pages_and_distinguish_unsigned_times_from_signed_values() {
    let mut page = fixture_json("ipc/valid/history-rows.json");
    let mut row = page["body"]["rows"][0].clone();
    row["ts_utc_ms"] = json!(u64::MAX);
    row["value"] = json!(i64::MIN);
    page["body"]["rows"] = json!([row]);
    let parse = |value: &Value| ipc_client::parse_frame(&serde_json::to_vec(value).unwrap());
    assert_eq!(serde_json::to_value(parse(&page).unwrap()).unwrap(), page);
    page["body"]["rows"][0]["value"] = json!(u64::MAX);
    assert!(parse(&page).is_err());
    page["body"]["rows"] = Value::Array(vec![row; 2001]);
    assert!(parse(&page).is_err());
    page["body"]["rows"].as_array_mut().unwrap().pop();
    assert!(parse(&page).is_ok());
}

#[test]
fn snapshot_ownership_survives_chunking_and_is_required_on_both_item_types() {
    let frame = fixture_json("ipc/valid/snapshot.json");
    let mut first = frame.clone();
    let mut last = frame.clone();
    first["body"]["final"] = json!(false);
    first["body"]["observations"] = json!([]);
    last["body"]["part"] = json!(2);
    for field in ["areas", "devices", "descriptors"] {
        last["body"][field] = json!([]);
    }
    let mut assembler = ipc_client::SnapshotAssembler::default();
    let mut push = |part: Value| {
        let frame = ipc_client::parse_frame(&serde_json::to_vec(&part).unwrap()).unwrap();
        let EnvelopeBody::Snapshot(body) = frame.body else {
            unreachable!()
        };
        assembler.push(body).unwrap()
    };
    assert!(push(first).is_none());
    let snapshot = push(last).unwrap();
    assert_eq!(snapshot.descriptors[0].device_id, snapshot.devices[0].id);
    assert_eq!(snapshot.observations[0].device_id, snapshot.devices[0].id);
    for field in ["descriptors", "observations"] {
        let mut bad = frame.clone();
        bad["body"][field][0]
            .as_object_mut()
            .unwrap()
            .remove("device_id");
        assert!(ipc_client::parse_frame(&serde_json::to_vec(&bad).unwrap()).is_err());
        for id in [json!(""), json!(null), json!(1)] {
            bad["body"][field][0]["device_id"] = id;
            assert!(ipc_client::parse_frame(&serde_json::to_vec(&bad).unwrap()).is_err());
        }
    }
}

#[test]
fn typed_form_rejects_legacy_and_ambiguous_enum_options() {
    let mut frame = fixture_json("ipc/valid/setup-typed-form.json");
    for options in [
        json!([]),
        json!(["Heat", "Off"]),
        json!([{"label":"Heat"}]),
        json!([{"value":"heat"}]),
        json!([{"value":"", "label":"Heat"}]),
        json!([{"value":"heat", "label":false}]),
        json!([{"value":"heat", "label":"Heat", "extra":true}]),
        json!([{"value":"heat", "label":"Heat"}, {"value":"heat", "label":"Other"}]),
    ] {
        frame["body"]["step"]["fields"][0]["options"] = options;
        assert!(
            ipc_client::parse_frame(&serde_json::to_vec(&frame).unwrap()).is_err(),
            "{frame}"
        );
    }
}

#[test]
fn optional_ipc_traceparent_is_preserved_and_validated_in_both_directions() {
    let mut frame = fixture_json("ipc/valid/setup-typed-form.json");
    let mut envelope = ipc_client::parse_frame(&serde_json::to_vec(&frame).unwrap()).unwrap();
    assert_eq!(
        envelope.traceparent.as_deref(),
        frame["traceparent"].as_str()
    );
    let encoded = ipc_client::encode_frame(&envelope).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&encoded[4..]).unwrap(),
        frame
    );
    for bad in [
        "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0g",
        "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
        "00-a-b-01",
    ] {
        frame["traceparent"] = json!(bad);
        assert!(
            ipc_client::parse_frame(&serde_json::to_vec(&frame).unwrap()).is_err(),
            "{bad}"
        );
        envelope.traceparent = Some(bad.to_string());
        assert!(ipc_client::encode_frame(&envelope).is_err(), "{bad}");
    }
    frame["traceparent"] = json!(null);
    assert!(ipc_client::parse_frame(&serde_json::to_vec(&frame).unwrap()).is_err());
    frame.as_object_mut().unwrap().remove("traceparent");
    let plain = ipc_client::parse_frame(&serde_json::to_vec(&frame).unwrap()).unwrap();
    assert_eq!(serde_json::to_value(plain).unwrap(), frame);
}

#[test]
fn invalid_ipc_fixtures_are_rejected_for_documented_rules() {
    for name in fixture_names("ipc/invalid") {
        let bytes = read_fixture(&format!("ipc/invalid/{name}"));
        let result = ipc_client::parse_frame(&bytes);
        assert!(result.is_err(), "ipc/invalid/{name} must be rejected");
        match name.as_str() {
            "duplicate-json-keys.json" => assert_eq!(result.unwrap_err(), FrameError::DuplicateKey),
            "temperature-not-in-tenths.json" => {
                assert_eq!(result.unwrap_err(), FrameError::NonIntegerNumber)
            }
            "v-not-1.json" => {
                assert_eq!(result.unwrap_err(), FrameError::InvalidEnvelope("v_not_1"))
            }
            "unknown-envelope-field.json" => assert_eq!(
                result.unwrap_err(),
                FrameError::InvalidEnvelope("unknown_field")
            ),
            "empty-request-id.json" => assert_eq!(
                result.unwrap_err(),
                FrameError::InvalidEnvelope("empty_string")
            ),
            _ => {}
        }
    }
}

#[test]
fn valid_rules_fixture_round_trips_semantically() {
    let bytes = read_fixture("rules/valid/hall-evening.json");
    let rule = api::parse_rule_json(&bytes).expect("valid rule fixture");
    let expected: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(serde_json::to_value(&rule).unwrap(), expected);
}

#[test]
fn all_valid_rules_fixtures_parse_and_match_embedded_api_schemas() {
    let names = fixture_names("rules/valid");
    assert!(!names.is_empty(), "rules valid fixtures are missing");
    for name in names {
        let relative = format!("rules/valid/{name}");
        let bytes = read_fixture(&relative);
        let rule = api::parse_rule_json(&bytes)
            .unwrap_or_else(|err| panic!("{relative} rejected by parser: {err}"));
        let expected: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(serde_json::to_value(&rule).unwrap(), expected, "{relative}");
        validate_with_schema(
            "api-requests.schema.json",
            &json!({"expected_revision": "0", "rule": expected.clone()}),
        )
        .unwrap_or_else(|err| panic!("{relative} api-requests: {err}"));
        validate_with_schema(
            "api-responses.schema.json",
            &json!({"rule": expected.clone(), "revision": "1"}),
        )
        .unwrap_or_else(|err| panic!("{relative} api-responses rule put: {err}"));
        validate_with_schema(
            "api-responses.schema.json",
            &json!({"rules": [expected], "revisions": {(rule.id.as_str()): "1"}}),
        )
        .unwrap_or_else(|err| panic!("{relative} api-responses rules list: {err}"));
    }
}

#[test]
fn invalid_rules_fixtures_are_rejected() {
    for name in fixture_names("rules/invalid") {
        let bytes = read_fixture(&format!("rules/invalid/{name}"));
        let result = api::parse_rule_json(&bytes);
        assert!(result.is_err(), "rules/invalid/{name} must be rejected");
        match name.as_str() {
            "duplicate-json-keys.json" => assert_eq!(result.unwrap_err(), FrameError::DuplicateKey),
            "temperature-not-in-tenths.json" => {
                assert_eq!(result.unwrap_err(), FrameError::NonIntegerNumber)
            }
            _ => {}
        }
        if name != "duplicate-json-keys.json" {
            let invalid: Value = serde_json::from_slice(&bytes).unwrap();
            assert!(
                validate_with_schema(
                    "api-requests.schema.json",
                    &json!({"expected_revision": "0", "rule": invalid.clone()}),
                )
                .is_err(),
                "api-requests.schema.json must reject rules/invalid/{name}"
            );
            assert!(
                validate_with_schema(
                    "api-responses.schema.json",
                    &json!({"rule": invalid, "revision": "1"}),
                )
                .is_err(),
                "api-responses.schema.json must reject rules/invalid/{name}"
            );
        }
    }
}

#[test]
fn rule_grammar_accepts_edges_and_rejects_strict_violations() {
    fn parse(value: Value) -> Result<ipc_client::Rule, FrameError> {
        api::parse_rule_json(&serde_json::to_vec(&value).unwrap())
    }
    let valid = [
        json!({"v":1,"id":"rule-1","when":{"cap":"motion-1","becomes":true},"then":[{"cap":"lamp-1","set":true}]}),
        json!({"v":1,"id":"rule-1","when":{"cap":"motion-1","equals":false},"then":[{"scene":"evening"}]}),
        json!({"v":1,"id":"rule-1","when":{"schedule":{"time":"00:00","days":["mon","sun"],"timezone":"Europe/Paris"}},"if":[{"window":{"start":"23:30","end":"00:30"}}],"then":[{"timer":{"name":"later","after_s":604800,"then":[{"cap":"lamp-1","set":1}]}}]}),
        json!({"v":1,"id":"rule-1","when":{"schedule":{"time":"23:59"}},"then":[{"cap":"lamp-1","set":true}]}),
        json!({"v":1,"id":"rule-1","when":{"cap":"motion-1","becomes":false,"for_s":1},"then":[{"cap":"lamp-1","set":null}]}),
    ];
    for value in valid {
        assert!(parse(value.clone()).is_ok(), "{value}");
    }

    let invalid = [
        json!({"v":1,"id":"rule-1","when":{"cap":"motion-1","becomes":true},"then":[{"cap":"lamp-1","set":true}],"release":{"when":{"schedule":{"time":"07:00"}},"then":[{"cap":"lamp-1","set":false}]}}),
        json!({"v":1,"id":"rule-1","when":{"cap":"motion-1","becomes":true},"then":[{"cap":"lamp-1","set":true}],"release":{"when":{"cap":"motion-1","equals":false},"then":[{"timer":{"name":"t","after_s":1,"then":[{"cap":"lamp-1","set":false}]}}]}}),
        json!({"v":1,"id":"rule-1","when":{"cap":"motion-1","becomes":true},"then":[{"timer":{"name":"t","after_s":1,"then":[{"timer":{"name":"u","after_s":1,"then":[{"cap":"lamp-1","set":false}]}}]}}]}),
        json!({"v":1,"id":"rule-1","when":{"cap":"motion-1","equals":true,"for_s":604801},"then":[{"cap":"lamp-1","set":true}]}),
        json!({"v":1,"id":"rule-1","when":{"cap":"motion-1","becomes":true},"then":[{"timer":{"name":"t","after_s":604801,"then":[{"cap":"lamp-1","set":false}]}}]}),
        json!({"v":1,"id":"rule-1","when":{"schedule":{"time":"07:00","days":["mon","mon"]}},"then":[{"cap":"lamp-1","set":true}]}),
        json!({"v":1,"id":"rule-1","when":{"cap":"motion-1","becomes":true},"if":[{"window":{"start":"08:00","end":"08:00"}}],"then":[{"cap":"lamp-1","set":true}]}),
        json!({"v":1,"id":"rule-1","when":{"schedule":{"time":"24:00"}},"then":[{"cap":"lamp-1","set":true}]}),
        json!({"v":1,"id":"rule-1","when":{"schedule":{"time":"07:60"}},"then":[{"cap":"lamp-1","set":true}]}),
        json!({"v":1,"id":"rule-1","when":{"schedule":{"time":"07:/5"}},"then":[{"cap":"lamp-1","set":true}]}),
        json!({"v":1,"id":"rule-1","when":{"schedule":{"time":"07:\u{0000}5"}},"then":[{"cap":"lamp-1","set":true}]}),
        json!({"v":1,"id":"rule-1","when":{"cap":"motion-1","becomes":true},"if":[{"window":{"start":"07: 5","end":"08:00"}}],"then":[{"cap":"lamp-1","set":true}]}),
        json!({"v":1,"id":"bad id","when":{"cap":"motion-1","becomes":true},"then":[{"cap":"lamp-1","set":true}]}),
        json!({"v":1,"id":"rule-1","when":{"cap":"motion-1","becomes":true},"then":[{"cap":"lamp-1","set":"x".repeat(65)}]}),
        json!({"v":1,"id":"rule-1","when":{"cap":"motion-1","becomes":true},"then":[]}),
        json!({"v":1,"id":"rule-1","when":{"cap":"motion-1","becomes":true},"if":[],"then":[{"cap":"lamp-1","set":true}]}),
        json!({"v":1,"id":"rule-1","when":{"cap":"motion-1","becomes":true,"equals":true},"then":[{"cap":"lamp-1","set":true}]}),
        json!({"v":1,"id":"rule-1","when":{"cap":"motion-1","becomes":true},"then":[{"scene":"evening","timer":{"name":"t","after_s":1,"then":[{"cap":"lamp-1","set":false}]}}]}),
        json!({"v":1,"id":"rule-1","when":{"cap":"motion-1","becomes":true},"if":[{"window":{"start":"07:00","end":"08:00","days":["mon","mon"]}}],"then":[{"cap":"lamp-1","set":true}]}),
    ];
    for value in invalid {
        assert!(parse(value.clone()).is_err(), "{value}");
    }

    let mut many = json!({
        "v": 1,
        "id": "rule-1",
        "when": {"cap": "motion-1", "becomes": true},
        "then": (0..64).map(|_| json!({"cap": "lamp-1", "set": true})).collect::<Vec<_>>(),
    });
    assert!(parse(many.clone()).is_ok());
    many["then"]
        .as_array_mut()
        .unwrap()
        .push(json!({"cap": "lamp-1", "set": true}));
    assert!(parse(many).is_err());
}

#[test]
fn frame_and_command_size_limits_are_enforced_before_use() {
    assert!(ipc_client::check_frame_length(0).is_err());
    assert!(ipc_client::check_frame_length(ipc_client::MAX_FRAME_LEN).is_ok());
    assert!(ipc_client::check_frame_length(ipc_client::MAX_FRAME_LEN + 1).is_err());
    assert!(ipc_client::parse_frame(&vec![b' '; ipc_client::MAX_FRAME_LEN + 1]).is_err());

    let large_target = "t".repeat(9_000);
    let value = json!({
        "v": 1,
        "kind": "command",
        "request_id": "req-oversized-command",
        "body": {
            "command_id": "cmd-1",
            "target": large_target,
            "value": "heat",
            "expected_epoch": "boot-1",
            "expected_revision": "1",
        }
    });
    let payload = serde_json::to_vec(&value).unwrap();
    assert!(payload.len() > ipc_client::MAX_COMMAND_FRAME_LEN);
    assert!(payload.len() < ipc_client::MAX_FRAME_LEN);
    assert!(matches!(
        ipc_client::parse_frame(&payload),
        Err(FrameError::CommandTooLarge(_))
    ));

    let envelope = Envelope::new(
        EnvelopeKind::Command,
        "req-oversized-command".to_string(),
        EnvelopeBody::Command(CommandBody {
            command_id: "cmd-1".to_string(),
            target: large_target,
            value: TypedValue::Str("heat".to_string()),
            expected_epoch: "boot-1".to_string(),
            expected_revision: Revision::parse("1").unwrap(),
        }),
    );
    assert!(matches!(
        ipc_client::encode_frame(&envelope),
        Err(FrameError::CommandTooLarge(_))
    ));
}

#[test]
fn nesting_and_non_integer_budgets_are_enforced_at_parser_boundary() {
    let mut nested = String::new();
    for _ in 0..(ipc_client::MAX_JSON_DEPTH + 2) {
        nested.push('[');
    }
    nested.push('1');
    for _ in 0..(ipc_client::MAX_JSON_DEPTH + 2) {
        nested.push(']');
    }
    assert_eq!(
        ipc_client::parse_strict_json(nested.as_bytes()).unwrap_err(),
        FrameError::TooDeep
    );
    assert_eq!(
        ipc_client::parse_strict_json(br#"{"v": 21.5}"#).unwrap_err(),
        FrameError::NonIntegerNumber
    );
    assert_eq!(
        ipc_client::parse_strict_json(br#"{"a": 1, "a": 2}"#).unwrap_err(),
        FrameError::DuplicateKey
    );
}
