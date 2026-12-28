use home_http::{ipc_client, replica, replication};

use ipc_client::{Area, Descriptor, Device, Observation, Revision, TypedValue};
use replica::{Replica, ReplicaApply};
use replication::{
    AckBody, DeltaBody, DeltaChange, HelloBody, ReplicationBody, ReplicationFrame, ResyncBody,
    ResyncReason, SnapshotEndBody, SnapshotPartBody,
};

fn rev(value: &str) -> Revision {
    Revision::parse(value).unwrap()
}

fn hello(epoch: &str, revision: &str) -> ReplicationFrame {
    ReplicationFrame::new(
        "hello",
        ReplicationBody::Hello(HelloBody {
            instance_id: "home-board-1".to_string(),
            epoch: epoch.to_string(),
            revision: rev(revision),
        }),
    )
}

fn area(id: &str, name: &str) -> Area {
    Area {
        id: id.to_string(),
        name: name.to_string(),
        parent_id: None,
    }
}

fn device(id: &str, name: &str) -> Device {
    Device {
        id: id.to_string(),
        instance_id: "inst-1".to_string(),
        name: name.to_string(),
        area_id: None,
        available: true,
    }
}

fn descriptor(target: &str) -> Descriptor {
    Descriptor {
        device_id: "dev-1".to_string(),
        target: target.to_string(),
        kind: "brightness".to_string(),
        unit: "percent".to_string(),
        access: "read_write".to_string(),
        min: Some(0),
        max: Some(100),
        step: Some(1),
        precision: Some(0),
        enum_values: None,
    }
}

fn observation(target: &str, value: i64, revision: &str) -> Observation {
    Observation {
        device_id: "dev-1".to_string(),
        target: target.to_string(),
        value: TypedValue::Int(value),
        quality: "confirmed".to_string(),
        observed_utc_ms: 1_766_352_000_000,
        revision: rev(revision),
        desired: None,
        pending_command_id: None,
    }
}

fn snapshot_part(
    snapshot_id: &str,
    part: i64,
    (epoch, revision): (&str, &str),
    areas: Vec<Area>,
    devices: Vec<Device>,
    descriptors: Vec<Descriptor>,
    observations: Vec<Observation>,
) -> ReplicationFrame {
    ReplicationFrame::new(
        "snap",
        ReplicationBody::SnapshotPart(SnapshotPartBody {
            snapshot_id: snapshot_id.to_string(),
            part,
            epoch: epoch.to_string(),
            revision: rev(revision),
            areas,
            devices,
            descriptors,
            observations,
        }),
    )
}

fn snapshot_end(snapshot_id: &str, epoch: &str, revision: &str, parts: i64) -> ReplicationFrame {
    ReplicationFrame::new(
        "snap-end",
        ReplicationBody::SnapshotEnd(SnapshotEndBody {
            snapshot_id: snapshot_id.to_string(),
            epoch: epoch.to_string(),
            revision: rev(revision),
            parts,
        }),
    )
}

#[test]
fn snapshot_parts_commit_atomically_and_filter_forbidden_records() {
    let mut replica = Replica::new();
    assert!(matches!(
        replica.apply_board_frame(&hello("boot-1", "1")).unwrap(),
        ReplicaApply::None
    ));
    assert!(replica.snapshot().is_none());

    let mut part1 = snapshot_part(
        "snap-1",
        1,
        ("boot-1", "1"),
        vec![
            area("living-room", "Living room"),
            area("raw", "192.168.1.10"),
        ],
        vec![
            device("dev-1", "Lamp"),
            device("dev-raw", "token=secret"),
            device("dev-mac", "AA:BB:CC:DD:EE:FF"),
        ],
        vec![
            descriptor("dev-1/main/brightness"),
            descriptor("local-admin/secret"),
        ],
        vec![
            observation("dev-1/main/brightness", 10, "1"),
            observation("local-admin/secret", 99, "1"),
        ],
    );
    part1.request_id = "part-1".to_string();
    assert!(matches!(
        replica.apply_board_frame(&part1).unwrap(),
        ReplicaApply::None
    ));
    assert!(
        replica.snapshot().is_none(),
        "partial snapshot must not commit"
    );

    let part2 = snapshot_part(
        "snap-1",
        2,
        ("boot-1", "1"),
        vec![],
        vec![device("dev-2", "Hall lamp")],
        vec![Descriptor {
            device_id: "dev-2".to_string(),
            ..descriptor("dev-2/main/brightness")
        }],
        vec![Observation {
            device_id: "dev-2".to_string(),
            ..observation("dev-2/main/brightness", 20, "1")
        }],
    );
    assert!(matches!(
        replica.apply_board_frame(&part2).unwrap(),
        ReplicaApply::None
    ));

    // Wrong terminal count is rejected and does not commit.
    let bad_end = snapshot_end("snap-1", "boot-1", "1", 1);
    assert!(matches!(
        replica.apply_board_frame(&bad_end).unwrap(),
        ReplicaApply::Resync(_)
    ));
    assert!(replica.snapshot().is_none());

    // Rebuild the sequence and commit with the correct count.
    assert!(matches!(
        replica.apply_board_frame(&part1).unwrap(),
        ReplicaApply::None
    ));
    assert!(matches!(
        replica.apply_board_frame(&part2).unwrap(),
        ReplicaApply::None
    ));
    let end = snapshot_end("snap-1", "boot-1", "1", 2);
    match replica.apply_board_frame(&end).unwrap() {
        ReplicaApply::Ack(AckBody { epoch, revision }) => {
            assert_eq!(epoch, "boot-1");
            assert_eq!(revision.as_str(), "1");
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
    let snapshot = replica.snapshot().expect("ready snapshot");
    assert_eq!(snapshot.areas.len(), 1);
    assert_eq!(snapshot.areas[0].id, "living-room");
    assert_eq!(snapshot.devices.len(), 2);
    assert!(
        snapshot
            .devices
            .iter()
            .all(|d| d.id != "dev-raw" && d.id != "dev-mac")
    );
    assert_eq!(snapshot.descriptors.len(), 2);
    assert!(
        snapshot
            .descriptors
            .iter()
            .all(|d| !d.target.contains("admin"))
    );
    assert_eq!(snapshot.observations.len(), 2);
    assert!(
        snapshot
            .observations
            .iter()
            .all(|o| o.target != "local-admin/secret")
    );
}

#[test]
fn display_words_are_not_secrets_and_unsafe_devices_leave_no_orphaned_capabilities() {
    let mut replica = Replica::new();
    let mut lamp = device("dev-1", "Badminton light");
    lamp.area_id = Some("private".to_string());
    let part = snapshot_part(
        "names",
        1,
        ("boot-1", "7"),
        vec![
            area("living", "Living room setup"),
            area("private", "Bridge 192.168.1.10:443"),
        ],
        vec![
            lamp,
            device("host", "Basement (bridge-1.LOCAL.)"),
            device("ip", "Lamp 10.1.2.3 - hall"),
            device("v6", "Lamp [fe80::2%eth0]"),
            device("mac", "Lamp AA:BB:CC:DD:EE:FF"),
            device("key", "Kitchen token=do-not-show"),
            device("dev-2", "Discovery session"),
        ],
        vec![
            descriptor("opaque"),
            Descriptor {
                device_id: "ip".into(),
                ..descriptor("orphan")
            },
            Descriptor {
                device_id: "missing".into(),
                ..descriptor("missing")
            },
            descriptor("wrong-device"),
        ],
        vec![
            observation("opaque", 12, "1"),
            Observation {
                device_id: "ip".into(),
                ..observation("orphan", 44, "2")
            },
            Observation {
                device_id: "dev-2".into(),
                ..observation("wrong-device", 55, "3")
            },
        ],
    );
    replica.apply_board_frame(&part).unwrap();
    replica
        .apply_board_frame(&snapshot_end("names", "boot-1", "7", 1))
        .unwrap();
    let snapshot = replica.snapshot().unwrap();
    assert_eq!(snapshot.areas, [area("living", "Living room setup")]);
    assert_eq!(
        snapshot.devices,
        [
            device("dev-1", "Badminton light"),
            device("dev-2", "Discovery session"),
        ]
    );
    assert_eq!(
        snapshot.descriptors,
        [descriptor("opaque"), descriptor("wrong-device")]
    );
    assert_eq!(snapshot.observations, [observation("opaque", 12, "1")]);

    let spoof = DeltaChange::Observation(Observation {
        device_id: "dev-2".into(),
        ..observation("opaque", 99, "2")
    });
    assert!(replica.sanitize_delta_change(&spoof).is_none());
    let delta = ReplicationFrame::new(
        "update",
        ReplicationBody::Delta(DeltaBody {
            epoch: "boot-1".into(),
            revision: rev("8"),
            changes: vec![spoof],
        }),
    );
    replica.apply_board_frame(&delta).unwrap();
    assert_eq!(
        replica.snapshot().unwrap().observations,
        snapshot.observations
    );
}

fn commit_snapshot(
    replica: &mut Replica,
    epoch: &str,
    revision: &str,
    descriptors: Vec<Descriptor>,
    observations: Vec<Observation>,
) {
    assert!(matches!(
        replica.apply_board_frame(&hello(epoch, revision)).unwrap(),
        ReplicaApply::None
    ));
    let part = snapshot_part(
        "snap-x",
        1,
        (epoch, revision),
        Vec::new(),
        vec![device("dev-1", "Lamp")],
        descriptors,
        observations,
    );
    assert!(matches!(
        replica.apply_board_frame(&part).unwrap(),
        ReplicaApply::None
    ));
    let end = snapshot_end("snap-x", epoch, revision, 1);
    assert!(matches!(
        replica.apply_board_frame(&end).unwrap(),
        ReplicaApply::Ack(_)
    ));
}

#[test]
fn deltas_require_contiguous_revision_and_drop_duplicates() {
    let mut replica = Replica::new();
    commit_snapshot(
        &mut replica,
        "boot-1",
        "5",
        vec![descriptor("t")],
        vec![observation("t", 1, "5")],
    );
    assert!(replica.is_ready());

    let delta = |revision: &str, value: i64| {
        ReplicationFrame::new(
            "delta",
            ReplicationBody::Delta(DeltaBody {
                epoch: "boot-1".to_string(),
                revision: rev(revision),
                changes: vec![DeltaChange::Observation(observation("t", value, revision))],
            }),
        )
    };

    // Duplicate revision is dropped without changing state or acknowledging.
    assert!(matches!(
        replica.apply_board_frame(&delta("5", 9)).unwrap(),
        ReplicaApply::None
    ));
    assert_eq!(
        replica.snapshot().unwrap().observations[0].value,
        TypedValue::Int(1)
    );

    // Gap requires resync and stops serving state.
    match replica.apply_board_frame(&delta("7", 9)).unwrap() {
        ReplicaApply::Resync(ResyncBody {
            reason,
            last_epoch,
            last_revision,
        }) => {
            assert_eq!(reason, ResyncReason::Gap);
            assert_eq!(last_epoch.as_deref(), Some("boot-1"));
            assert_eq!(
                last_revision.map(|r| r.as_str().to_string()).as_deref(),
                Some("5")
            );
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert!(replica.snapshot().is_none());

    // The board may satisfy the resync cursor from its replay ring. Stay
    // read-only until contiguous replay reaches the observed high-water mark.
    assert!(matches!(
        replica.apply_board_frame(&delta("6", 7)).unwrap(),
        ReplicaApply::Ack(_)
    ));
    assert!(!replica.is_ready());
    assert!(matches!(
        replica.apply_board_frame(&delta("7", 9)).unwrap(),
        ReplicaApply::Ack(_)
    ));
    assert_eq!(
        replica.snapshot().unwrap().observations[0].value,
        TypedValue::Int(9)
    );
    assert!(matches!(
        replica.apply_board_frame(&delta("6", 7)).unwrap(),
        ReplicaApply::None
    ));
    assert_eq!(
        replica.snapshot().unwrap().observations[0].value,
        TypedValue::Int(9)
    );

    // Recover with a fresh snapshot, then contiguous delta applies.
    commit_snapshot(
        &mut replica,
        "boot-1",
        "5",
        vec![descriptor("t")],
        vec![observation("t", 1, "5")],
    );
    match replica.apply_board_frame(&delta("6", 7)).unwrap() {
        ReplicaApply::Ack(AckBody { epoch, revision }) => {
            assert_eq!(epoch, "boot-1");
            assert_eq!(revision.as_str(), "6");
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert_eq!(
        replica.snapshot().unwrap().observations[0].value,
        TypedValue::Int(7)
    );

    // Stale epoch triggers resync with stale_epoch.
    let stale = ReplicationFrame::new(
        "delta",
        ReplicationBody::Delta(DeltaBody {
            epoch: "boot-old".to_string(),
            revision: rev("7"),
            changes: vec![DeltaChange::Observation(observation("t", 8, "7"))],
        }),
    );
    match replica.apply_board_frame(&stale).unwrap() {
        ReplicaApply::Resync(body) => assert_eq!(body.reason, ResyncReason::StaleEpoch),
        other => panic!("unexpected: {other:?}"),
    }

    // Disconnect clears readiness and returns a reconnect cursor.
    replica.mark_disconnected();
    assert!(replica.snapshot().is_none());
    assert_eq!(
        replica
            .resync_body(ResyncReason::Reconnect)
            .last_epoch
            .as_deref(),
        Some("boot-1")
    );
}

#[test]
fn delta_availability_and_unknown_targets_are_filtered() {
    let mut replica = Replica::new();
    let mut devices = vec![device("dev-1", "Lamp")];
    assert!(matches!(
        replica.apply_board_frame(&hello("boot-1", "1")).unwrap(),
        ReplicaApply::None
    ));
    let part = snapshot_part(
        "snap-1",
        1,
        ("boot-1", "1"),
        Vec::new(),
        devices.clone(),
        vec![descriptor("t")],
        vec![observation("t", 1, "1")],
    );
    replica.apply_board_frame(&part).unwrap();
    let end = snapshot_end("snap-1", "boot-1", "1", 1);
    replica.apply_board_frame(&end).unwrap();

    let delta = ReplicationFrame::new(
        "delta",
        ReplicationBody::Delta(DeltaBody {
            epoch: "boot-1".to_string(),
            revision: rev("2"),
            changes: vec![
                DeltaChange::Availability {
                    device_id: "dev-1".to_string(),
                    available: false,
                },
                DeltaChange::Observation(observation("hidden", 9, "2")),
            ],
        }),
    );
    assert!(matches!(
        replica.apply_board_frame(&delta).unwrap(),
        ReplicaApply::Ack(_)
    ));
    let snapshot = replica.snapshot().unwrap();
    assert!(!snapshot.devices[0].available);
    assert!(snapshot.observations.iter().all(|o| o.target != "hidden"));
    devices.clear();
}
