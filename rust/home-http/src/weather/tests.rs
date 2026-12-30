use super::*;
use crate::replication::FixedClock;
use openidconnect::http::Response;
use serde_json::{Value, json};

const NOW: u64 = 1_798_545_600_000; // 2026-12-29 12:00 UTC

fn location() -> Location {
    Location::parse(Some("Lyon"), Some("45.75"), Some("4.85"))
        .unwrap()
        .unwrap()
}

fn forecast() -> Value {
    json!({
        "latitude": 45.75, "longitude": 4.85, "timezone": "Europe/Paris",
        "daily_units": {
            "time": "iso8601", "weather_code": "wmo code", "temperature_2m_max": "°C",
            "temperature_2m_min": "°C", "precipitation_probability_max": "%",
            "wind_speed_10m_max": "km/h"
        },
        "daily": {
            "time": ["2026-12-29", "2026-12-30", "2026-12-31", "2027-01-01", "2027-01-02"],
            "weather_code": [61, 0.0, 3, 45, 99],
            "temperature_2m_max": [8.4, 6, 8, 3.34, 10.1],
            "temperature_2m_min": [4.7, -2.37, 1, 0, 3.2],
            "precipitation_probability_max": [13, null, 0, 100, 57.0],
            "wind_speed_10m_max": [10.8, null, 0, 22, 16.3]
        }
    })
}

fn response(value: Value) -> HttpResponse {
    Response::builder()
        .header("Content-Type", "application/json; charset=utf-8")
        .body(serde_json::to_vec(&value).unwrap())
        .unwrap()
}

#[test]
fn location_is_explicit_and_never_part_of_the_forecast_url_as_text() {
    assert!(Location::parse(None, None, None).unwrap().is_none());
    let (name, lat, lon) = (Some("L’Haÿ-les-Roses"), Some("45.75"), Some("4.85"));
    assert!(Location::parse(name, lat, lon).unwrap().is_some());
    for (city, latitude, longitude) in [
        (None, lat, lon), (name, None, lon), (name, lat, None),
        (Some(""), lat, lon), (Some("  "), lat, lon), (Some("A\nB"), lat, lon),
        (Some("https://example.org"), lat, lon), (Some(&"A".repeat(256)), lat, lon),
        (name, Some("NaN"), lon), (name, Some("-91"), lon), (name, Some(""), lon),
        (name, lat, Some("181")), (name, lat, Some("4&other=1")),
    ] {
        assert!(Location::parse(city, latitude, longitude).is_err());
    }
    let request = location().request().unwrap();
    assert_eq!(request.method(), "GET");
    assert_eq!(request.uri().to_string(), concat!(
        "https://api.open-meteo.com/v1/forecast?latitude=45.75&longitude=4.85",
        "&daily=weather_code,temperature_2m_max,temperature_2m_min,",
        "precipitation_probability_max,wind_speed_10m_max&timezone=Europe%2FParis&forecast_days=5"
    ));
    assert!(request.headers().keys().all(|name| name == "accept"));
}

#[test]
fn projects_only_the_forecast_and_preserves_unavailable_values() {
    let weather = parse_forecast(&location(), &response(forecast()), NOW).unwrap();
    let value = serde_json::to_value(&weather).unwrap();
    assert_eq!(value.as_object().unwrap().len(), 3);
    assert_eq!(value["city"], "Lyon");
    assert_eq!(value["updated_utc_ms"], NOW);
    assert_eq!(value["days"][0], json!({
        "date": "2026-12-29", "code": 61, "high_c10": 84, "low_c10": 47,
        "precipitation_pct": 13, "wind_kmh": 11
    }));
    assert_eq!(value["days"][1], json!({
        "date": "2026-12-30", "code": 0, "high_c10": 60, "low_c10": -24,
        "precipitation_pct": null, "wind_kmh": null
    }));
    assert_eq!(value["days"][2]["precipitation_pct"], 0);
    assert_eq!(value["days"][2]["wind_kmh"], 0);
    let bytes = serde_json::to_vec(&weather).unwrap();
    assert!(Weather::decode(&bytes, NOW + EXPIRE_MS - 1).unwrap() == weather);
    let expired = Weather::decode(&bytes, NOW + EXPIRE_MS).unwrap();
    assert!(expired == Weather::empty(&location()));
    let empty = br#"{"city":"Lyon","updated_utc_ms":null,"days":[]}"#;
    assert!(Weather::decode(empty, NOW).unwrap() == expired);
}

#[test]
fn provider_rejects_errors_unexpected_units_and_invalid_or_misaligned_days() {
    let mut bad = response(forecast());
    *bad.status_mut() = StatusCode::FOUND;
    assert!(parse_forecast(&location(), &bad, NOW).is_none());
    *bad.status_mut() = StatusCode::OK;
    bad.headers_mut().insert("content-type", "text/html".parse().unwrap());
    assert!(parse_forecast(&location(), &bad, NOW).is_none());
    for (path, replacement) in [
        ("/timezone", json!("UTC")),
        ("/daily_units/temperature_2m_max", json!("°F")),
        ("/daily_units/wind_speed_10m_max", json!("mph")),
        ("/daily/time/1", json!("2026-12-31")),
        ("/daily/time/3", json!("2026-12-32")),
        ("/daily/time/4", json!("2027-1-2")),
        ("/daily/weather_code/2", json!(4)),
        ("/daily/weather_code/1", json!(61.1)),
        ("/daily/temperature_2m_max/1", Value::Null),
        ("/daily/temperature_2m_min/1", json!(6.01)),
        ("/daily/temperature_2m_min/1", json!(-200)),
        ("/daily/precipitation_probability_max/0", json!(100.01)),
        ("/daily/wind_speed_10m_max/1", json!(-0.1)),
        ("/daily/wind_speed_10m_max", json!([10, 11, 12, 13])),
    ] {
        let mut data = forecast();
        *data.pointer_mut(path).unwrap() = replacement;
        assert!(parse_forecast(&location(), &response(data), NOW).is_none(), "{path}");
    }
    assert!(parse_forecast(&location(), &response(forecast()), NOW + 11 * 3_600_000).is_none());
}

#[test]
fn wire_requires_exact_bounded_objects_and_real_civil_dates() {
    let weather = parse_forecast(&location(), &response(forecast()), NOW).unwrap();
    let bytes = serde_json::to_vec(&weather).unwrap();
    assert!(Weather::decode(&bytes, NOW - 3_600_000).is_none());
    let mut oversized = bytes;
    oversized.resize(4097, b' ');
    assert!(Weather::decode(&oversized, NOW).is_none());
    for invalid in [
        r#"{"city":"Lyon","days":[]}"#,
        r#"{"city":"Lyon","updated_utc_ms":null,"days":[],"latitude":0}"#,
        r#"{"city":"Lyon","city":"Lyon","updated_utc_ms":null,"days":[]}"#,
        r#"["Lyon",null,[]]"#,
    ] {
        assert!(Weather::decode(invalid.as_bytes(), NOW).is_none());
    }
    for (path, replacement) in [
        ("/city", json!("")), ("/updated_utc_ms", Value::Null), ("/days", json!([])),
        ("/days/0/date", json!("2026-12-28")), ("/days/1/code", json!(100)),
        ("/days/1/high_c10", json!(1.2)), ("/days/2/low_c10", json!(1000)),
        ("/days/0/precipitation_pct", json!(101)), ("/days/3/wind_kmh", json!(-1)),
        ("/days/1", json!(["2026-12-30", 0, 60, -24, null, null])),
    ] {
        let mut data = serde_json::to_value(&weather).unwrap();
        *data.pointer_mut(path).unwrap() = replacement;
        assert!(Weather::decode(&serde_json::to_vec(&data).unwrap(), NOW).is_none(), "{path}");
    }
    let mut data = serde_json::to_value(&weather).unwrap();
    data["days"][1].as_object_mut().unwrap().remove("wind_kmh");
    assert!(Weather::decode(&serde_json::to_vec(&data).unwrap(), NOW).is_none());
}

#[test]
fn paris_midnight_changes_utc_hour_on_both_clock_transitions() {
    for (utc, expected) in [
        ("2026-03-28T22:30:00Z", "2026-03-28"),
        ("2026-03-29T22:30:00Z", "2026-03-30"),
        ("2026-10-24T22:30:00Z", "2026-10-25"),
        ("2026-10-25T22:30:00Z", "2026-10-25"),
        ("2026-10-25T23:00:00Z", "2026-10-26"),
    ] {
        let ms = DateTime::parse_from_rfc3339(utc).unwrap().timestamp_millis();
        assert_eq!(paris_date(ms as u64).unwrap().to_string(), expected);
    }
}

#[test]
fn no_forecast_from_malformed_or_oversized_provider_json() {
    let mut bad = response(forecast());
    bad.body_mut().resize(16 * 1024 + 1, b' ');
    assert!(parse_forecast(&location(), &bad, NOW).is_none());
    bad.body_mut().truncate(20);
    assert!(parse_forecast(&location(), &bad, NOW).is_none());
}

#[tokio::test(start_paused = true)]
async fn polls_on_startup_then_hourly_and_retries_without_refreshing_failed_data() {
    let location = location();
    let (output, mut input) = watch::channel(Weather::empty(&location));
    let clock = FixedClock::new(NOW);
    let start = Instant::now();
    let mut attempts = 0;
    let fetch = async || {
        attempts += 1;
        let seconds = start.elapsed().as_secs();
        clock.set(NOW + seconds * 1000);
        match attempts {
            1 => {
                assert_eq!(seconds, 0);
                Some(response(forecast()))
            }
            2 => {
                assert_eq!(seconds, 3600);
                std::future::pending().await
            }
            3 => {
                assert_eq!(seconds, 3900);
                Some(response(json!({"error": true})))
            }
            4 => {
                assert_eq!(seconds, 4200);
                let mut recovered = forecast();
                recovered["daily"]["weather_code"][0] = json!(3);
                Some(response(recovered))
            }
            _ => panic!("unexpected fetch"),
        }
    };
    let observe = async {
        input.changed().await.unwrap();
        assert_eq!(input.borrow().updated_utc_ms, Some(NOW));
        tokio::time::sleep(Duration::from_secs(4100)).await;
        assert!(!input.has_changed().unwrap());
        assert_eq!(input.borrow().updated_utc_ms, Some(NOW));
        input.changed().await.unwrap();
        assert_eq!(input.borrow().updated_utc_ms, Some(NOW + 4_200_000));
        assert_eq!(input.borrow().days[0].code, 3);
    };
    tokio::select! {
        () = poll_with(&location, &clock, &output, fetch) => panic!("poller exited"),
        () = observe => {}
    }
}
