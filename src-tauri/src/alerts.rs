use chrono::Utc;
use tauri::{AppHandle, Emitter};
use uuid::Uuid;

use crate::db::{get_alerts_paginated, init_db, insert_alert, acknowledge_alert as db_acknowledge};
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

    if let Ok(conn) = init_db(app) {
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
pub fn get_alerts(app: AppHandle, page: u32) -> Result<Vec<Alert>, String> {
    let conn = init_db(&app).map_err(|e| format!("db_error:{e}"))?;
    get_alerts_paginated(&conn, page as i64).map_err(|e| format!("db_error:{e}"))
}

/// Mark an alert as acknowledged.
#[tauri::command]
pub fn acknowledge_alert(app: AppHandle, id: String) -> Result<(), String> {
    let conn = init_db(&app).map_err(|e| format!("db_error:{e}"))?;
    db_acknowledge(&conn, &id).map_err(|e| format!("db_error:{e}"))
}
