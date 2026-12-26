use crate::db::Db;
use axum::http::StatusCode;
use chrono::{Duration, NaiveDateTime};
use std::path::Path;
use tracing::{error, info};

const DEFAULT_HOURS: i64 = 3;
const ANON_MAX_DAYS: i64 = 30;
const CLEANUP_SECS: u64 = 600;

/// Turns the `expires_at` field into a UTC time, `None` means it never expires
pub fn parse(
    raw: Option<&str>,
    logged_in: bool,
    now: NaiveDateTime,
) -> Result<Option<NaiveDateTime>, (StatusCode, &'static str)> {
    let raw = raw.unwrap_or("").trim();

    if raw == "never" {
        return if logged_in {
            Ok(None)
        } else {
            Err((
                StatusCode::FORBIDDEN,
                "Log in to create links that never expire",
            ))
        };
    }

    let at = if raw.is_empty() {
        Some(now + Duration::hours(DEFAULT_HOURS))
    } else {
        parse_duration(raw)
            .and_then(|d| now.checked_add_signed(d))
            .or_else(|| parse_datetime(raw))
    }
    .ok_or((
        StatusCode::BAD_REQUEST,
        "expires_at must be like 30m, 3h, 7d, never, or a UTC time like 2026-02-15T12:00",
    ))?;

    if at <= now {
        return Err((StatusCode::BAD_REQUEST, "expires_at is in the past"));
    }
    if !logged_in && at > now + Duration::days(ANON_MAX_DAYS) {
        return Err((
            StatusCode::BAD_REQUEST,
            "Log in to keep links for more than 30 days",
        ));
    }

    Ok(Some(at))
}

fn parse_duration(raw: &str) -> Option<Duration> {
    let unit = raw.chars().last()?;
    let n: u32 = raw[..raw.len() - unit.len_utf8()].parse().ok()?;
    match unit {
        'm' => Some(Duration::minutes(n.into())),
        'h' => Some(Duration::hours(n.into())),
        'd' => Some(Duration::days(n.into())),
        _ => None,
    }
}

fn parse_datetime(raw: &str) -> Option<NaiveDateTime> {
    let raw = raw.trim_end_matches('Z');
    NaiveDateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S%.f")
        .or_else(|_| NaiveDateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M"))
        .ok()
}

/// Deletes an uploaded file and the directory made for it
pub async fn remove_stored(path: &str) {
    if let Err(e) = tokio::fs::remove_file(path).await {
        error!("Cannot delete {}: {}", path, e);
    }
    if let Some(dir) = Path::new(path).parent() {
        // Fails if there is anything else in it, which is what we want
        let _ = tokio::fs::remove_dir(dir).await;
    }
}

pub async fn cleanup_loop(db: Db) {
    let mut timer = tokio::time::interval(std::time::Duration::from_secs(CLEANUP_SECS));
    loop {
        timer.tick().await;
        match db.delete_expired_files().await {
            Ok(files) => {
                for file in &files {
                    remove_stored(&file.path).await;
                }
                if !files.is_empty() {
                    info!("Deleted {} expired files", files.len());
                }
            }
            Err(e) => error!("Cannot delete expired files: {}", e),
        }
        if let Err(e) = db.delete_expired_urls().await {
            error!("Cannot delete expired urls: {}", e);
        }
    }
}
