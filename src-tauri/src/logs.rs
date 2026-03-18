use std::fs;
use std::io::Write;

use tauri::AppHandle;

use crate::db::{get_log_events_filtered, get_log_events_paginated, init_db, severity_to_str};
use crate::types::LogFilters;

/// Return a paginated list of log events (page is 1-indexed, 50 per page).
/// If any filter fields are provided they are applied with AND semantics.
#[tauri::command]
pub fn get_logs(
    app: AppHandle,
    page: u32,
    module: Option<String>,
    from: Option<String>,
    to: Option<String>,
    keyword: Option<String>,
) -> Result<Vec<crate::types::LogRecord>, String> {
    let conn = init_db(&app).map_err(|e| format!("db_error:{e}"))?;
    let filters = LogFilters { module, from, to, keyword };
    get_log_events_filtered(&conn, &filters, page as i64).map_err(|e| format!("db_error:{e}"))
}

/// Export log events matching the given filters to a CSV file at `path`.
/// Returns the resolved path on success.
#[tauri::command]
pub fn export_logs(
    app: AppHandle,
    path: String,
    module: Option<String>,
    from: Option<String>,
    to: Option<String>,
    keyword: Option<String>,
) -> Result<String, String> {
    let conn = init_db(&app).map_err(|e| format!("db_error:{e}"))?;
    let filters = LogFilters { module, from, to, keyword };

    // Collect all pages
    let mut all_records = Vec::new();
    let mut page: i64 = 1;
    loop {
        let batch = get_log_events_filtered(&conn, &filters, page)
            .map_err(|e| format!("db_error:{e}"))?;
        let done = batch.len() < 50;
        all_records.extend(batch);
        if done { break; }
        page += 1;
    }

    let mut file = fs::File::create(&path).map_err(|e| format!("io_error:{e}"))?;
    writeln!(file, "id,severity,source_module,description,timestamp")
        .map_err(|e| format!("io_error:{e}"))?;

    for r in &all_records {
        // Escape description: wrap in quotes and double any internal quotes
        let desc = r.description.replace('"', "\"\"");
        writeln!(
            file,
            "{},{},{},\"{}\",{}",
            r.id,
            severity_to_str(&r.severity),
            r.source_module,
            desc,
            r.timestamp,
        )
        .map_err(|e| format!("io_error:{e}"))?;
    }

    Ok(path)
}
