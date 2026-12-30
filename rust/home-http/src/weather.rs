//! Optional board-side forecast. Only the bounded display projection crosses WSS.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Datelike, Days, NaiveDate, TimeDelta, Weekday};
use openidconnect::http::header::{ACCEPT, CONTENT_TYPE};
use openidconnect::http::{Request, StatusCode};
use openidconnect::{HttpRequest, HttpResponse};
use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer, Serialize};
use tokio::sync::watch;
use tokio::time::{Instant, sleep_until, timeout};

use crate::oidc::HttpsClient;
use crate::replication::Clock;

pub const HEADER: &str = "x-home-weather";
pub const EXPIRE_MS: u64 = 6 * 60 * 60 * 1000;
const MAX_SKEW_MS: u64 = 5 * 60 * 1000;
const DAYS: usize = 5;
const MAX_WIND_KMH: u16 = 500;
const TEMP_C10: std::ops::RangeInclusive<i16> = -1000..=700;
const POLL: Duration = Duration::from_secs(3600);
const RETRY: Duration = Duration::from_secs(300);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Location {
    city: String,
    latitude: f64,
    longitude: f64,
}

fn valid_city(city: &str) -> bool {
    city.len() <= 128
        && city.trim() == city
        && city.chars().any(char::is_alphabetic)
        && city
            .chars()
            .all(|c| c.is_alphabetic() || matches!(c, ' ' | '-' | '.' | '\'' | '’'))
}

impl Location {
    pub fn from_env() -> Result<Option<Self>, &'static str> {
        let city = std::env::var_os("HOME_HTTP_WEATHER_CITY");
        let latitude = std::env::var_os("HOME_HTTP_WEATHER_LATITUDE");
        let longitude = std::env::var_os("HOME_HTTP_WEATHER_LONGITUDE");
        fn text(value: &std::ffi::OsStr) -> Result<&str, &'static str> {
            value.to_str().ok_or("invalid weather configuration")
        }
        Self::parse(
            city.as_deref().map(text).transpose()?,
            latitude.as_deref().map(text).transpose()?,
            longitude.as_deref().map(text).transpose()?,
        )
    }

    fn parse(
        city: Option<&str>,
        latitude: Option<&str>,
        longitude: Option<&str>,
    ) -> Result<Option<Self>, &'static str> {
        let (city, latitude, longitude) = match (city, latitude, longitude) {
            (None, None, None) => return Ok(None),
            (Some(city), Some(lat), Some(lon)) if valid_city(city) => (city, lat, lon),
            _ => return Err("invalid weather configuration"),
        };
        let coordinate = |value: &str, limit: f64| {
            value
                .parse::<f64>()
                .ok()
                .filter(|n| (-limit..=limit).contains(n))
                .ok_or("invalid weather configuration")
        };
        Ok(Some(Self {
            city: city.to_owned(),
            latitude: coordinate(latitude, 90.0)?,
            longitude: coordinate(longitude, 180.0)?,
        }))
    }

    fn request(&self) -> Option<HttpRequest> {
        let uri = format!(
            "https://api.open-meteo.com/v1/forecast?latitude={}&longitude={}\
             &daily=weather_code,temperature_2m_max,temperature_2m_min,\
             precipitation_probability_max,wind_speed_10m_max\
             &timezone=Europe%2FParis&forecast_days=5",
            self.latitude, self.longitude
        );
        Request::get(uri)
            .header(ACCEPT, "application/json")
            .body(Vec::new())
            .ok()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Weather {
    pub city: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub updated_utc_ms: Option<u64>,
    #[serde(deserialize_with = "decode_days")]
    pub days: Vec<Day>,
}

impl fmt::Debug for Weather {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Weather").finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Day {
    pub date: String,
    pub code: u8,
    pub high_c10: i16,
    pub low_c10: i16,
    #[serde(deserialize_with = "Option::deserialize")]
    pub precipitation_pct: Option<u8>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub wind_kmh: Option<u16>,
}

// Serde structs otherwise accept positional arrays in place of JSON objects.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MapOnly<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for MapOnly<T> {
            type Value = Object<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }
        deserializer.deserialize_map(MapOnly(std::marker::PhantomData))
    }
}

fn decode_days<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Day>, D::Error> {
    let days = Vec::<Object<Day>>::deserialize(deserializer)?;
    Ok(days.into_iter().map(|day| day.0).collect())
}

fn paris_date(ms: u64) -> Option<NaiveDate> {
    let utc = DateTime::from_timestamp_millis(ms.try_into().ok()?)?.naive_utc();
    // Modern EU summer time runs from 01:00 UTC on the last Sunday of
    // March to 01:00 UTC on the last Sunday of October, independent of host TZ.
    let transition = |month| {
        NaiveDate::from_ymd_opt(utc.year(), month, 31)?
            .week(Weekday::Sun)
            .first_day()
            .and_hms_opt(1, 0, 0)
    };
    let summer = (transition(3)?..transition(10)?).contains(&utc);
    let offset = TimeDelta::hours(if summer { 2 } else { 1 });
    Some(utc.checked_add_signed(offset)?.date())
}

impl Weather {
    pub fn empty(location: &Location) -> Self {
        Self {
            city: location.city.clone(),
            updated_utc_ms: None,
            days: Vec::new(),
        }
    }

    pub fn decode(bytes: &[u8], now_ms: u64) -> Option<Self> {
        if bytes.len() > 4096 {
            return None;
        }
        let Object(mut weather) = serde_json::from_slice::<Object<Self>>(bytes).ok()?;
        if !valid_city(&weather.city) {
            return None;
        }
        match weather.updated_utc_ms {
            Some(updated) if updated <= now_ms.saturating_add(MAX_SKEW_MS) => {
                weather.validate_days(updated)?;
                weather.expire(now_ms);
            }
            None if weather.days.is_empty() => {}
            _ => return None,
        }
        Some(weather)
    }

    fn validate_days(&self, updated: u64) -> Option<()> {
        if updated == 0 || self.days.len() != DAYS {
            return None;
        }
        let first = paris_date(updated)?;
        for (i, day) in self.days.iter().enumerate() {
            if day.date != first.checked_add_days(Days::new(i as u64))?.to_string()
                || !matches!(
                    day.code,
                    0..=3 | 45 | 48 | 51 | 53 | 55..=57 | 61 | 63 | 65..=67 | 71 | 73 | 75
                        | 77 | 80..=82 | 85 | 86 | 95 | 96 | 99
                )
                || !TEMP_C10.contains(&day.high_c10)
                || !TEMP_C10.contains(&day.low_c10)
                || day.low_c10 > day.high_c10
                || day.precipitation_pct.is_some_and(|pct| pct > 100)
                || day.wind_kmh.is_some_and(|wind| wind > MAX_WIND_KMH)
            {
                return None;
            }
        }
        Some(())
    }

    pub fn expire(&mut self, now_ms: u64) {
        if let Some(updated) = self.updated_utc_ms
            && now_ms.saturating_sub(updated) >= EXPIRE_MS
        {
            self.updated_utc_ms = None;
            self.days.clear();
        }
    }
}

#[derive(Deserialize)]
struct Forecast {
    #[serde(default)]
    error: bool,
    timezone: String,
    daily_units: Object<Units>,
    daily: Object<Daily>,
}

#[derive(Deserialize)]
struct Units {
    time: String,
    weather_code: String,
    temperature_2m_max: String,
    temperature_2m_min: String,
    precipitation_probability_max: String,
    wind_speed_10m_max: String,
}

#[derive(Deserialize)]
struct Daily {
    time: [String; DAYS],
    weather_code: [f64; DAYS],
    temperature_2m_max: [f64; DAYS],
    temperature_2m_min: [f64; DAYS],
    precipitation_probability_max: [Option<f64>; DAYS],
    wind_speed_10m_max: [Option<f64>; DAYS],
}

fn parse_forecast(location: &Location, response: &HttpResponse, now_ms: u64) -> Option<Weather> {
    let media_type = response.headers().get(CONTENT_TYPE)?.to_str().ok()?;
    if response.status() != StatusCode::OK
        || !media_type
            .split(';')
            .next()?
            .trim()
            .eq_ignore_ascii_case("application/json")
        || response.body().len() > 16 * 1024
    {
        return None;
    }
    let Object(forecast) = serde_json::from_slice::<Object<Forecast>>(response.body()).ok()?;
    let units = forecast.daily_units.0;
    if forecast.error
        || forecast.timezone != "Europe/Paris"
        || units.time != "iso8601"
        || units.weather_code != "wmo code"
        || units.temperature_2m_max != "°C"
        || units.temperature_2m_min != "°C"
        || units.precipitation_probability_max != "%"
        || units.wind_speed_10m_max != "km/h"
    {
        return None;
    }

    let daily = forecast.daily.0;
    let mut days = Vec::with_capacity(DAYS);
    for (i, date) in daily.time.into_iter().enumerate() {
        let code = daily.weather_code[i];
        let high = daily.temperature_2m_max[i] * 10.0;
        let low = daily.temperature_2m_min[i] * 10.0;
        let rain = daily.precipitation_probability_max[i];
        let wind = daily.wind_speed_10m_max[i];
        // Check before rounding: never clamp malformed observations into range.
        if code.fract() != 0.0
            || !(0.0..=99.0).contains(&code)
            || high > f64::from(*TEMP_C10.end())
            || low < f64::from(*TEMP_C10.start())
            || low > high
            || rain.is_some_and(|p| !(0.0..=100.0).contains(&p))
            || wind.is_some_and(|w| !(0.0..=f64::from(MAX_WIND_KMH)).contains(&w))
        {
            return None;
        }
        days.push(Day {
            date,
            code: code as u8,
            high_c10: high.round() as i16,
            low_c10: low.round() as i16,
            precipitation_pct: rain.map(|p| p.round() as u8),
            wind_kmh: wind.map(|w| w.round() as u16),
        });
    }
    let weather = Weather {
        city: location.city.clone(),
        updated_utc_ms: Some(now_ms),
        days,
    };
    weather.validate_days(now_ms)?;
    Some(weather)
}

/// Run once in connect mode, outside the WSS reconnect loop.
pub async fn poll(location: Location, clock: Arc<dyn Clock>, output: watch::Sender<Weather>) {
    let fetch = async || {
        let http = HttpsClient::production().ok()?;
        http.send(location.request()?).await.ok()
    };
    poll_with(&location, clock.as_ref(), &output, fetch).await;
}

async fn poll_with(
    location: &Location,
    clock: &dyn Clock,
    output: &watch::Sender<Weather>,
    mut fetch: impl AsyncFnMut() -> Option<HttpResponse>,
) {
    loop {
        let started = Instant::now();
        let response = timeout(REQUEST_TIMEOUT, fetch()).await;
        let now_ms = clock.now_ms();
        let next = match response {
            Ok(Some(response)) => parse_forecast(location, &response, now_ms).ok_or("invalid"),
            Ok(None) => Err("transport"),
            Err(_) => Err("timeout"),
        };
        let delay = match next {
            Ok(weather) => {
                output.send_replace(weather);
                tracing::info!(operation = "weather.poll", outcome = "ok");
                POLL
            }
            Err(code) => {
                output.send_if_modified(|current| {
                    let updated = current.updated_utc_ms;
                    current.expire(now_ms);
                    updated != current.updated_utc_ms
                });
                tracing::warn!(
                    operation = "weather.poll",
                    outcome = "error",
                    error_code = code
                );
                RETRY
            }
        };
        // Schedule from this attempt's start, not from an accumulating tick queue.
        sleep_until(started + delay).await;
    }
}

#[cfg(test)]
mod tests;
