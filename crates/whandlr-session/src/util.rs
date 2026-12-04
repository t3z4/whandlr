//! Utility helpers exposed through the daemon: weather (Open-Meteo),
//! timezone aware date and time reporting, and a small safe calculator.
//!
//! The calculator is a pure recursive descent parser. It never evaluates
//! input through a shell or an expression engine, so hostile input can only
//! produce a parse error.

use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use serde::Serialize;
use whandlr_core::now_unix;

use crate::actor::lock;
use crate::{Daemon, SessionError};

#[derive(Clone, Debug, Serialize)]
pub struct WeatherReport {
    pub location_name: String,
    pub latitude: f64,
    pub longitude: f64,
    pub temperature_c: f64,
    pub condition: String,
    pub humidity_percent: Option<f64>,
    pub wind_kmh: Option<f64>,
    pub today_min_c: f64,
    pub today_max_c: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct DateTimeReport {
    pub timezone: String,
    pub iso: String,
    pub human: String,
    pub unix: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct CalcResult {
    pub expression: String,
    pub result: f64,
}

/// Extract an IANA timezone name from a zoneinfo path, for example
/// `/usr/share/zoneinfo/Asia/Makassar` or a relative symlink target such
/// as `../usr/share/zoneinfo/Europe/London`. Returns `None` when the
/// path carries no zoneinfo component or nothing follows it.
fn zone_name_from_path(path: &std::path::Path) -> Option<String> {
    let mut parts = Vec::new();
    let mut seen_zoneinfo = false;
    for component in path.components() {
        let text = component.as_os_str().to_str()?;
        if seen_zoneinfo {
            parts.push(text);
        } else if text == "zoneinfo" {
            seen_zoneinfo = true;
        }
    }
    if seen_zoneinfo && !parts.is_empty() {
        Some(parts.join("/"))
    } else {
        None
    }
}

/// Candidate IANA name from a `TZ` environment value. Handles the plain
/// name form (`Asia/Makassar`), the colon prefixed form, and absolute
/// or relative zoneinfo paths. POSIX offset specs such as `EST5EDT`
/// yield whatever name they carry; the caller validates the candidate
/// by parsing it and moves on when it does not parse.
fn zone_name_from_tz_env(value: &str) -> Option<String> {
    let trimmed = value.trim().strip_prefix(':').unwrap_or(value.trim());
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains('/') {
        match zone_name_from_path(std::path::Path::new(trimmed)) {
            Some(name) => return Some(name),
            None => return Some(trimmed.to_owned()),
        }
    }
    Some(trimmed.to_owned())
}

/// Candidate IANA name from the `/etc/localtime` symlink target, when
/// the file is a symlink into a zoneinfo tree.
#[cfg(unix)]
fn zone_name_from_localtime() -> Option<String> {
    let target = std::fs::read_link("/etc/localtime").ok()?;
    zone_name_from_path(&target)
}

#[cfg(not(unix))]
fn zone_name_from_localtime() -> Option<String> {
    None
}

/// First candidate that parses as a known timezone wins. Candidates
/// are tried in order, so environment configuration beats the system
/// symlink, matching how the C library resolves local time.
fn pick_local_timezone(candidates: &[Option<String>]) -> Option<(String, chrono_tz::Tz)> {
    for candidate in candidates.iter().flatten() {
        if let Ok(zone) = candidate.parse::<chrono_tz::Tz>() {
            return Some((candidate.clone(), zone));
        }
    }
    None
}

/// The daemon local timezone: the `TZ` environment variable first,
/// then the `/etc/localtime` symlink target, and UTC when neither
/// yields a known IANA name. There is deliberately no hardcoded
/// regional default: a daemon reports the zone of the machine it
/// actually runs on.
fn local_timezone() -> (String, chrono_tz::Tz) {
    let from_env = std::env::var("TZ")
        .ok()
        .and_then(|v| zone_name_from_tz_env(&v));
    let candidates = [from_env, zone_name_from_localtime()];
    match pick_local_timezone(&candidates) {
        Some(found) => found,
        None => ("UTC".to_owned(), chrono_tz::Tz::UTC),
    }
}

/// Blocking JSON fetcher used by the weather helper. Tests substitute a
/// fake that serves fixture bodies keyed by URL substring.
pub trait WeatherFetcher: Send + Sync {
    fn get_json(&self, url: &str) -> Result<String, String>;
}

pub struct UreqFetcher;

impl WeatherFetcher for UreqFetcher {
    fn get_json(&self, url: &str) -> Result<String, String> {
        let mut response = ureq::get(url).call().map_err(|e| e.to_string())?;
        response
            .body_mut()
            .read_to_string()
            .map_err(|e| e.to_string())
    }
}

fn url_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte));
            }
            _ => {
                out.push_str(&format!("%{byte:02X}"));
            }
        }
    }
    out
}

fn weather_condition(code: i64) -> &'static str {
    match code {
        0 => "Clear sky",
        1 | 2 => "Partly cloudy",
        3 => "Overcast",
        45 | 48 => "Fog",
        51 | 53 | 55 => "Drizzle",
        61 | 63 | 65 => "Rain",
        66 | 67 => "Freezing rain",
        71 | 73 | 75 | 77 => "Snow",
        80..=82 => "Rain showers",
        85 | 86 => "Snow showers",
        95 => "Thunderstorm",
        96 | 99 => "Thunderstorm with hail",
        _ => "Unknown",
    }
}

fn json_f64(value: &serde_json::Value, key: &str) -> Option<f64> {
    value.get(key).and_then(serde_json::Value::as_f64)
}

fn json_i64(value: &serde_json::Value, key: &str) -> Option<i64> {
    value.get(key).and_then(serde_json::Value::as_i64)
}

fn json_first_f64(value: &serde_json::Value, key: &str) -> Option<f64> {
    value
        .get(key)
        .and_then(serde_json::Value::as_array)
        .and_then(|items| items.first())
        .and_then(serde_json::Value::as_f64)
}

const WEATHER_CACHE_TTL_SECS: u64 = 300;
const WEATHER_CACHE_MAX_ENTRIES: usize = 256;

/// Bounded weather cache: at most 256 entries, with insertion order
/// tracked so the oldest inserted entry is evicted first when full.
#[derive(Default)]
pub(crate) struct WeatherCache {
    entries: HashMap<String, (Instant, WeatherReport)>,
    order: VecDeque<String>,
}

impl WeatherCache {
    fn get(&self, key: &str) -> Option<WeatherReport> {
        match self.entries.get(key) {
            Some((stored, report)) if stored.elapsed().as_secs() < WEATHER_CACHE_TTL_SECS => {
                Some(report.clone())
            }
            _ => None,
        }
    }

    fn put(&mut self, key: &str, report: &WeatherReport) {
        // Drop expired entries first so stale data never forces out
        // fresh entries.
        let expired: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, (stored, _))| stored.elapsed().as_secs() >= WEATHER_CACHE_TTL_SECS)
            .map(|(key, _)| key.clone())
            .collect();
        for key in &expired {
            self.entries.remove(key);
            self.order.retain(|k| k != key);
        }
        if self.entries.contains_key(key) {
            self.order.retain(|k| k != key);
        } else {
            while self.entries.len() >= WEATHER_CACHE_MAX_ENTRIES {
                match self.order.pop_front() {
                    Some(oldest) => {
                        self.entries.remove(&oldest);
                    }
                    None => break,
                }
            }
        }
        self.entries
            .insert(key.to_owned(), (Instant::now(), report.clone()));
        self.order.push_back(key.to_owned());
    }
}

impl Daemon {
    fn weather_cache_get(&self, key: &str) -> Option<WeatherReport> {
        lock(&self.weather_cache).get(key)
    }

    fn weather_cache_put(&self, key: &str, report: &WeatherReport) {
        lock(&self.weather_cache).put(key, report);
    }

    pub async fn util_weather(
        &self,
        location: Option<&str>,
        latitude: Option<f64>,
        longitude: Option<f64>,
    ) -> Result<WeatherReport, SessionError> {
        let explicit_coords = match (latitude, longitude) {
            (Some(lat), Some(lon)) => Some((lat, lon)),
            _ => None,
        };
        // The name cache is only consulted for name based lookups. A
        // coordinate fetch must never read or populate the loc:{name}
        // entry: the name was not geocoded to those coordinates, so
        // caching the result under the name would poison later lookups
        // for that name with the wrong place.
        if explicit_coords.is_none() {
            if let Some(name) = location {
                if let Some(report) = self.weather_cache_get(&format!("loc:{name}")) {
                    return Ok(report);
                }
            }
        }
        // `geocoded_name` is set only when the coordinates were actually
        // resolved by geocoding the provided location string.
        let (lat, lon, geocoded_name) = match explicit_coords {
            Some((lat, lon)) => (lat, lon, None),
            _ => {
                let name = location.ok_or_else(|| {
                    SessionError::Validation(
                        "weather needs a location or both latitude and longitude".to_owned(),
                    )
                })?;
                if name.trim().is_empty() {
                    return Err(SessionError::Validation(
                        "weather location must not be empty".to_owned(),
                    ));
                }
                let url = format!(
                    "https://geocoding-api.open-meteo.com/v1/search?name={}&count=1&language=en&format=json",
                    url_encode(name)
                );
                let fetcher = self.fetcher_arc();
                let body = tokio::task::spawn_blocking(move || fetcher.get_json(&url))
                    .await
                    .map_err(|e| SessionError::Util(format!("weather task failed: {e}")))?
                    .map_err(SessionError::Util)?;
                let parsed: serde_json::Value = serde_json::from_str(&body)
                    .map_err(|e| SessionError::Util(format!("geocoding response: {e}")))?;
                let first = parsed
                    .get("results")
                    .and_then(serde_json::Value::as_array)
                    .and_then(|items| items.first())
                    .ok_or_else(|| SessionError::Validation(format!("unknown location: {name}")))?;
                let lat = json_f64(first, "latitude").ok_or_else(|| {
                    SessionError::Util("geocoding response has no latitude".to_owned())
                })?;
                let lon = json_f64(first, "longitude").ok_or_else(|| {
                    SessionError::Util("geocoding response has no longitude".to_owned())
                })?;
                (lat, lon, Some(name.to_owned()))
            }
        };
        // Validate coordinates the same way send_location does, no
        // matter whether they came from the caller or from geocoding:
        // an out-of-range or non-finite pair must fail here as a
        // validation error, never travel upstream and come back as a
        // confusing provider error or poison the coordinate cache.
        // Range membership is false for NaN, so NaN is rejected too.
        if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
            return Err(SessionError::Validation(
                "latitude must be between -90 and 90 and longitude between -180 and 180".to_owned(),
            ));
        }
        let coord_key = format!("{lat:.2},{lon:.2}");
        if let Some(report) = self.weather_cache_get(&coord_key) {
            // The coord key entry always carries the coordinate label.
            // A name lookup returns a named copy and caches that copy
            // under loc:{name} only; the stored coord entry is never
            // renamed, so a later coordinate lookup in the same cell
            // still returns the coordinate label.
            if let Some(name) = &geocoded_name {
                let mut named = report.clone();
                named.location_name = name.clone();
                self.weather_cache_put(&format!("loc:{name}"), &named);
                return Ok(named);
            }
            return Ok(report);
        }
        let url = format!(
            "https://api.open-meteo.com/v1/forecast?latitude={lat}&longitude={lon}&current=temperature_2m,relative_humidity_2m,weather_code,wind_speed_10m&daily=temperature_2m_max,temperature_2m_min&forecast_days=1&timezone=auto"
        );
        let fetcher = self.fetcher_arc();
        let body = tokio::task::spawn_blocking(move || fetcher.get_json(&url))
            .await
            .map_err(|e| SessionError::Util(format!("weather task failed: {e}")))?
            .map_err(SessionError::Util)?;
        let parsed: serde_json::Value = serde_json::from_str(&body)
            .map_err(|e| SessionError::Util(format!("forecast response: {e}")))?;
        let current = parsed.get("current").ok_or_else(|| {
            SessionError::Util("forecast response has no current block".to_owned())
        })?;
        let daily = parsed
            .get("daily")
            .ok_or_else(|| SessionError::Util("forecast response has no daily block".to_owned()))?;
        // The report stored under the coordinate key always carries
        // the coordinate key itself as its location name, never a
        // geocoded place name.
        let report = WeatherReport {
            location_name: coord_key.clone(),
            latitude: lat,
            longitude: lon,
            temperature_c: json_f64(current, "temperature_2m").ok_or_else(|| {
                SessionError::Util("forecast response has no temperature".to_owned())
            })?,
            condition: weather_condition(json_i64(current, "weather_code").unwrap_or(-1))
                .to_owned(),
            humidity_percent: json_f64(current, "relative_humidity_2m"),
            wind_kmh: json_f64(current, "wind_speed_10m"),
            today_min_c: json_first_f64(daily, "temperature_2m_min").ok_or_else(|| {
                SessionError::Util("forecast response has no daily minimum".to_owned())
            })?,
            today_max_c: json_first_f64(daily, "temperature_2m_max").ok_or_else(|| {
                SessionError::Util("forecast response has no daily maximum".to_owned())
            })?,
        };
        self.weather_cache_put(&coord_key, &report);
        if let Some(name) = &geocoded_name {
            let mut named = report.clone();
            named.location_name = name.clone();
            self.weather_cache_put(&format!("loc:{name}"), &named);
            return Ok(named);
        }
        Ok(report)
    }

    pub fn util_datetime(&self, tz: Option<&str>) -> Result<DateTimeReport, SessionError> {
        let (tz_name, zone) = match tz {
            Some(name) => {
                let zone: chrono_tz::Tz = name
                    .parse()
                    .map_err(|_| SessionError::Validation(format!("unknown timezone: {name}")))?;
                (name.to_owned(), zone)
            }
            None => local_timezone(),
        };
        let now = chrono::Utc::now().with_timezone(&zone);
        Ok(DateTimeReport {
            timezone: tz_name,
            iso: now.to_rfc3339(),
            human: now.format("%A, %d %B %Y, %H:%M %Z").to_string(),
            unix: now_unix(),
        })
    }

    pub fn util_calculate(&self, expression: &str) -> Result<CalcResult, SessionError> {
        let result = evaluate(expression)
            .map_err(|e| SessionError::Validation(format!("calculation: {e}")))?;
        Ok(CalcResult {
            expression: expression.to_owned(),
            result,
        })
    }
}

// The fetcher field lives on Daemon in the crate root; this helper keeps
// the access in one place for this module.
impl Daemon {
    pub(crate) fn fetcher_arc(&self) -> std::sync::Arc<dyn WeatherFetcher> {
        std::sync::Arc::clone(&self.weather_fetcher)
    }
}

/// Evaluate an arithmetic expression. Supports `+ - * / % ^` (with `^`
/// right associative and binding tighter than `*` and `/`), unary minus,
/// parentheses, the functions `sqrt`, `abs`, `min`, `max`, and the
/// constants `pi` and `e`. Unary minus follows the standard convention:
/// it binds looser than `^`, so `-2^2` is `-(2^2)` = -4, while the
/// exponent itself may be signed, so `2^-2` is 0.25.
pub fn evaluate(expression: &str) -> Result<f64, String> {
    if expression.chars().count() > 200 {
        return Err("expression is too long".to_owned());
    }
    let mut parser = Parser {
        chars: expression.chars().collect(),
        pos: 0,
    };
    let value = parser.parse_expr()?;
    parser.skip_ws();
    if parser.pos != parser.chars.len() {
        return Err(format!(
            "unexpected trailing input at position {}",
            parser.pos
        ));
    }
    // Never hand a non-finite result to callers: JSON would render it
    // as null. Overflow such as 10^400 is an error, not infinity.
    if !value.is_finite() {
        return Err("result is not a finite number".to_owned());
    }
    Ok(value)
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let current = self.peek();
        if current.is_some() {
            self.pos += 1;
        }
        current
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(c) if c.is_whitespace()) {
            self.pos += 1;
        }
    }

    fn expect_char(&mut self, want: char) -> Result<(), String> {
        self.skip_ws();
        if self.bump() == Some(want) {
            Ok(())
        } else {
            Err(format!("expected {want} at position {}", self.pos))
        }
    }

    fn parse_expr(&mut self) -> Result<f64, String> {
        let mut lhs = self.parse_term()?;
        loop {
            self.skip_ws();
            match self.peek() {
                Some('+') => {
                    self.pos += 1;
                    lhs += self.parse_term()?;
                }
                Some('-') => {
                    self.pos += 1;
                    lhs -= self.parse_term()?;
                }
                _ => return Ok(lhs),
            }
        }
    }

    fn parse_term(&mut self) -> Result<f64, String> {
        let mut lhs = self.parse_unary()?;
        loop {
            self.skip_ws();
            match self.peek() {
                Some('*') => {
                    self.pos += 1;
                    lhs *= self.parse_unary()?;
                }
                Some('/') => {
                    self.pos += 1;
                    let rhs = self.parse_unary()?;
                    if rhs == 0.0 {
                        return Err("division by zero".to_owned());
                    }
                    lhs /= rhs;
                }
                Some('%') => {
                    self.pos += 1;
                    let rhs = self.parse_unary()?;
                    if rhs == 0.0 {
                        return Err("division by zero".to_owned());
                    }
                    lhs %= rhs;
                }
                _ => return Ok(lhs),
            }
        }
    }

    fn parse_power(&mut self) -> Result<f64, String> {
        let base = self.parse_atom()?;
        self.skip_ws();
        if self.peek() == Some('^') {
            self.pos += 1;
            // The exponent goes through parse_unary so it may carry
            // its own sign (2^-2) and chains right-associatively
            // (2^3^2 = 2^(3^2)) via parse_unary's call to parse_power.
            let exponent = self.parse_unary()?;
            let result = base.powf(exponent);
            if !result.is_finite() {
                return Err("result is not a finite number".to_owned());
            }
            return Ok(result);
        }
        Ok(base)
    }

    fn parse_unary(&mut self) -> Result<f64, String> {
        // A run of signs applies to the whole power that follows, so
        // unary minus binds looser than `^`: -2^2 = -(2^2) = -4.
        let mut negate = false;
        loop {
            self.skip_ws();
            match self.peek() {
                Some('-') => {
                    self.pos += 1;
                    negate = !negate;
                }
                Some('+') => {
                    self.pos += 1;
                }
                _ => break,
            }
        }
        let value = self.parse_power()?;
        Ok(if negate { -value } else { value })
    }

    fn parse_atom(&mut self) -> Result<f64, String> {
        self.skip_ws();
        match self.peek() {
            Some('(') => {
                self.pos += 1;
                let value = self.parse_expr()?;
                self.expect_char(')')?;
                Ok(value)
            }
            Some(c) if c.is_ascii_digit() || c == '.' => self.parse_number(),
            Some(c) if c.is_ascii_alphabetic() => self.parse_name(),
            other => Err(format!("unexpected character: {other:?}")),
        }
    }

    fn parse_number(&mut self) -> Result<f64, String> {
        let start = self.pos;
        let mut seen_dot = false;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                self.pos += 1;
            } else if c == '.' && !seen_dot {
                seen_dot = true;
                self.pos += 1;
            } else {
                break;
            }
        }
        let text: String = self
            .chars
            .get(start..self.pos)
            .map(|s| s.iter().collect())
            .unwrap_or_default();
        text.parse::<f64>()
            .map_err(|_| format!("invalid number: {text}"))
    }

    fn parse_name(&mut self) -> Result<f64, String> {
        let start = self.pos;
        while matches!(self.peek(), Some(c) if c.is_ascii_alphanumeric() || c == '_') {
            self.pos += 1;
        }
        let name: String = self
            .chars
            .get(start..self.pos)
            .map(|s| s.iter().collect())
            .unwrap_or_default();
        match name.as_str() {
            "pi" => Ok(std::f64::consts::PI),
            "e" => Ok(std::f64::consts::E),
            "sqrt" => {
                self.expect_char('(')?;
                let arg = self.parse_expr()?;
                self.expect_char(')')?;
                if arg < 0.0 {
                    return Err("sqrt of a negative number".to_owned());
                }
                Ok(arg.sqrt())
            }
            "abs" => {
                self.expect_char('(')?;
                let arg = self.parse_expr()?;
                self.expect_char(')')?;
                Ok(arg.abs())
            }
            "min" | "max" => {
                self.expect_char('(')?;
                let first = self.parse_expr()?;
                self.expect_char(',')?;
                let second = self.parse_expr()?;
                self.expect_char(')')?;
                if name == "min" {
                    Ok(first.min(second))
                } else {
                    Ok(first.max(second))
                }
            }
            _ => Err(format!("unknown name: {name}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zone_name_comes_out_of_zoneinfo_paths() {
        assert_eq!(
            zone_name_from_path(std::path::Path::new("/usr/share/zoneinfo/Asia/Makassar")),
            Some("Asia/Makassar".to_owned())
        );
        assert_eq!(
            zone_name_from_path(std::path::Path::new("../usr/share/zoneinfo/Europe/London")),
            Some("Europe/London".to_owned())
        );
        assert_eq!(
            zone_name_from_path(std::path::Path::new("/etc/localtime")),
            None
        );
        assert_eq!(
            zone_name_from_path(std::path::Path::new("/usr/share/zoneinfo")),
            None
        );
    }

    #[test]
    fn tz_env_forms_resolve_to_candidate_names() {
        assert_eq!(
            zone_name_from_tz_env("Asia/Makassar"),
            Some("Asia/Makassar".to_owned())
        );
        assert_eq!(
            zone_name_from_tz_env(":Europe/London"),
            Some("Europe/London".to_owned())
        );
        assert_eq!(
            zone_name_from_tz_env("/usr/share/zoneinfo/Australia/Sydney"),
            Some("Australia/Sydney".to_owned())
        );
        assert_eq!(zone_name_from_tz_env(""), None);
        assert_eq!(zone_name_from_tz_env(":"), None);
    }

    #[test]
    fn local_timezone_picks_first_parseable_candidate_else_utc() {
        let picked = pick_local_timezone(&[Some("Not/AZone".to_owned()), Some("UTC".to_owned())]);
        assert_eq!(picked.map(|(name, _)| name), Some("UTC".to_owned()));
        let picked = pick_local_timezone(&[
            Some("Asia/Makassar".to_owned()),
            Some("Europe/London".to_owned()),
        ]);
        assert_eq!(
            picked.map(|(name, _)| name),
            Some("Asia/Makassar".to_owned())
        );
        assert!(pick_local_timezone(&[None, Some("Not/AZone".to_owned())]).is_none());
        // Whatever the host resolves to, the name must round trip as a
        // valid zone; on a host with no usable configuration it is UTC.
        let (name, zone) = local_timezone();
        assert_eq!(name.parse::<chrono_tz::Tz>(), Ok(zone));
    }
}
