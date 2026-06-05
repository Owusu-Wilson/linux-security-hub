use chrono::Utc;
use tauri::{AppHandle, Emitter, Manager};
use uuid::Uuid;

use crate::db::{self, get_alerts_paginated, insert_alert, acknowledge_alert as db_acknowledge};
use crate::types::{Alert, Severity};

// ---------------------------------------------------------------------------
// Internal alert generator — called by other modules
// ---------------------------------------------------------------------------

/// Create an alert, persist it to the DB, and emit a `new_alert` Tauri event.
pub fn generate_alert(app: &AppHandle, severity: Severity, source_module: &str, description: &str) {
    let alert = Alert {
        id: Uuid::new_v4().to_string(),
        severity,
        source_module: source_module.to_string(),
        description: description.to_string(),
        timestamp: Utc::now().to_rfc3339(),
        acknowledged: false,
    };

    let state = app.state::<db::DbState>();
    let lock_result = state.0.lock();
    if let Ok(conn) = lock_result {
        let _ = insert_alert(&conn, &alert);
    }

    let _ = app.emit("new_alert", &alert);
}

// ---------------------------------------------------------------------------
// Tauri commands
// ---------------------------------------------------------------------------

/// Return a paginated list of alerts (page is 1-indexed, 50 per page),
/// ordered by timestamp descending.
#[tauri::command]
pub async fn get_alerts(app: AppHandle, page: u32) -> Result<Vec<Alert>, String> {
    tokio::task::spawn_blocking(move || {
        let state = app.state::<db::DbState>();
        let conn = state.0.lock().map_err(|e| format!("db_lock_error:{e}"))?;
        get_alerts_paginated(&conn, page as i64).map_err(|e| format!("db_error:{e}"))
    }).await.map_err(|e| format!("join_error:{e}"))?
}

/// Mark an alert as acknowledged.
#[tauri::command]
pub async fn acknowledge_alert(app: AppHandle, id: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        let state = app.state::<db::DbState>();
        let conn = state.0.lock().map_err(|e| format!("db_lock_error:{e}"))?;
        db_acknowledge(&conn, &id).map_err(|e| format!("db_error:{e}"))
    }).await.map_err(|e| format!("join_error:{e}"))?
}
