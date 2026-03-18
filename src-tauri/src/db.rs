use rusqlite::{Connection, Result as SqlResult, params};
use tauri::{AppHandle, Manager};
use crate::types::{Alert, LogRecord, LogFilters, Severity};

const PAGE_SIZE: i64 = 50;

/// Opens (or creates) the SQLite database at the app data directory and runs
/// schema migrations.  The resolved path is typically
/// `~/.local/share/linux-security-center/lsc.db`.
pub fn init_db(app_handle: &AppHandle) -> SqlResult<Connection> {
    let data_dir = app_handle
        .path()
        .app_data_dir()
        .expect("failed to resolve app data directory");

    std::fs::create_dir_all(&data_dir)
        .expect("failed to create app data directory");

    let db_path = data_dir.join("lsc.db");
    let conn = Connection::open(&db_path)?;

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS alerts (
            id           TEXT PRIMARY KEY,
            severity     TEXT NOT NULL,
            source       TEXT NOT NULL,
            description  TEXT NOT NULL,
            timestamp    TEXT NOT NULL,
            acknowledged INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS log_events (
            id          TEXT PRIMARY KEY,
            severity    TEXT NOT NULL,
            source      TEXT NOT NULL,
            description TEXT NOT NULL,
            timestamp   TEXT NOT NULL
        );",
    )?;

    Ok(conn)
}

// ---------------------------------------------------------------------------
// Alerts CRUD
// ---------------------------------------------------------------------------

/// Persist a new alert to the database.
pub fn insert_alert(conn: &Connection, alert: &Alert) -> SqlResult<()> {
    conn.execute(
        "INSERT INTO alerts (id, severity, source, description, timestamp, acknowledged)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            alert.id,
            severity_to_str(&alert.severity),
            alert.source_module,
            alert.description,
            alert.timestamp,
            alert.acknowledged as i32,
        ],
    )?;
    Ok(())
}

/// Return a page of alerts ordered by timestamp descending (page is 1-indexed).
pub fn get_alerts_paginated(conn: &Connection, page: i64) -> SqlResult<Vec<Alert>> {
    let offset = (page - 1) * PAGE_SIZE;
    let mut stmt = conn.prepare(
        "SELECT id, severity, source, description, timestamp, acknowledged
         FROM alerts
         ORDER BY timestamp DESC
         LIMIT ?1 OFFSET ?2",
    )?;

    let rows = stmt.query_map(params![PAGE_SIZE, offset], |row| {
        Ok(Alert {
            id: row.get(0)?,
            severity: str_to_severity(&row.get::<_, String>(1)?),
            source_module: row.get(2)?,
            description: row.get(3)?,
            timestamp: row.get(4)?,
            acknowledged: row.get::<_, i32>(5)? != 0,
        })
    })?;

    rows.collect()
}

/// Mark an alert as acknowledged.
pub fn acknowledge_alert(conn: &Connection, id: &str) -> SqlResult<()> {
    conn.execute(
        "UPDATE alerts SET acknowledged = 1 WHERE id = ?1",
        params![id],
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Log events CRUD
// ---------------------------------------------------------------------------

/// Persist a new log event to the database.
pub fn insert_log_event(conn: &Connection, record: &LogRecord) -> SqlResult<()> {
    conn.execute(
        "INSERT INTO log_events (id, severity, source, description, timestamp)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            record.id,
            severity_to_str(&record.severity),
            record.source_module,
            record.description,
            record.timestamp,
        ],
    )?;
    Ok(())
}

/// Return a page of log events ordered by timestamp descending (page is 1-indexed).
pub fn get_log_events_paginated(conn: &Connection, page: i64) -> SqlResult<Vec<LogRecord>> {
    let offset = (page - 1) * PAGE_SIZE;
    let mut stmt = conn.prepare(
        "SELECT id, severity, source, description, timestamp
         FROM log_events
         ORDER BY timestamp DESC
         LIMIT ?1 OFFSET ?2",
    )?;

    let rows = stmt.query_map(params![PAGE_SIZE, offset], |row| {
        Ok(LogRecord {
            id: row.get(0)?,
            severity: str_to_severity(&row.get::<_, String>(1)?),
            source_module: row.get(2)?,
            description: row.get(3)?,
            timestamp: row.get(4)?,
        })
    })?;

    rows.collect()
}

/// Return log events matching the supplied filters, paginated (page is 1-indexed).
///
/// Filters are applied with AND semantics.  The keyword filter is
/// case-insensitive and matches anywhere in the description.
pub fn get_log_events_filtered(
    conn: &Connection,
    filters: &LogFilters,
    page: i64,
) -> SqlResult<Vec<LogRecord>> {
    let offset = (page - 1) * PAGE_SIZE;

    // Collect WHERE fragments and the corresponding string values in order.
    let mut clauses: Vec<&str> = Vec::new();
    let mut values: Vec<String> = Vec::new();

    if let Some(ref m) = filters.module {
        clauses.push("source = ?");
        values.push(m.clone());
    }
    if let Some(ref f) = filters.from {
        clauses.push("timestamp >= ?");
        values.push(f.clone());
    }
    if let Some(ref t) = filters.to {
        clauses.push("timestamp <= ?");
        values.push(t.clone());
    }
    if let Some(ref k) = filters.keyword {
        clauses.push("LOWER(description) LIKE '%' || LOWER(?) || '%'");
        values.push(k.clone());
    }

    let where_clause = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };

    let sql = format!(
        "SELECT id, severity, source, description, timestamp
         FROM log_events
         {where_clause}
         ORDER BY timestamp DESC
         LIMIT ? OFFSET ?"
    );

    // Append limit/offset to the values vec so we can use params_from_iter.
    values.push(PAGE_SIZE.to_string());
    values.push(offset.to_string());

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(values.iter()), |row| {
        Ok(LogRecord {
            id: row.get(0)?,
            severity: str_to_severity(&row.get::<_, String>(1)?),
            source_module: row.get(2)?,
            description: row.get(3)?,
            timestamp: row.get(4)?,
        })
    })?;

    rows.collect()
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

pub fn severity_to_str(s: &Severity) -> &'static str {
    match s {
        Severity::High => "High",
        Severity::Medium => "Medium",
        Severity::Info => "Info",
    }
}

pub fn str_to_severity(s: &str) -> Severity {
    match s {
        "High" => Severity::High,
        "Medium" => Severity::Medium,
        _ => Severity::Info,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Severity;

    fn open_test_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS alerts (
                id           TEXT PRIMARY KEY,
                severity     TEXT NOT NULL,
                source       TEXT NOT NULL,
                description  TEXT NOT NULL,
                timestamp    TEXT NOT NULL,
                acknowledged INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS log_events (
                id          TEXT PRIMARY KEY,
                severity    TEXT NOT NULL,
                source      TEXT NOT NULL,
                description TEXT NOT NULL,
                timestamp   TEXT NOT NULL
            );",
        )
        .unwrap();
        conn
    }

    fn make_alert(id: &str, severity: Severity, ack: bool) -> Alert {
        Alert {
            id: id.to_string(),
            severity,
            source_module: "test".to_string(),
            description: format!("desc {id}"),
            timestamp: format!("2024-01-01T00:00:0{id}Z"),
            acknowledged: ack,
        }
    }

    fn make_log(id: &str, source: &str, description: &str, timestamp: &str) -> LogRecord {
        LogRecord {
            id: id.to_string(),
            severity: Severity::Info,
            source_module: source.to_string(),
            description: description.to_string(),
            timestamp: timestamp.to_string(),
        }
    }

    #[test]
    fn test_insert_and_get_alert() {
        let conn = open_test_db();
        let alert = make_alert("1", Severity::High, false);
        insert_alert(&conn, &alert).unwrap();

        let page = get_alerts_paginated(&conn, 1).unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].id, "1");
        assert!(!page[0].acknowledged);
    }

    #[test]
    fn test_acknowledge_alert() {
        let conn = open_test_db();
        let alert = make_alert("2", Severity::Medium, false);
        insert_alert(&conn, &alert).unwrap();
        acknowledge_alert(&conn, "2").unwrap();

        let page = get_alerts_paginated(&conn, 1).unwrap();
        assert!(page[0].acknowledged);
    }

    #[test]
    fn test_insert_and_get_log_event() {
        let conn = open_test_db();
        let record = make_log("1", "network", "firewall changed", "2024-01-01T00:00:00Z");
        insert_log_event(&conn, &record).unwrap();

        let page = get_log_events_paginated(&conn, 1).unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].source_module, "network");
    }

    #[test]
    fn test_log_filter_by_module() {
        let conn = open_test_db();
        insert_log_event(&conn, &make_log("1", "network", "net event", "2024-01-01T00:00:01Z")).unwrap();
        insert_log_event(&conn, &make_log("2", "vpn", "vpn event", "2024-01-01T00:00:02Z")).unwrap();

        let filters = LogFilters {
            module: Some("network".to_string()),
            from: None,
            to: None,
            keyword: None,
        };
        let results = get_log_events_filtered(&conn, &filters, 1).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].source_module, "network");
    }

    #[test]
    fn test_log_filter_by_keyword() {
        let conn = open_test_db();
        insert_log_event(&conn, &make_log("1", "file", "Quarantine action taken", "2024-01-01T00:00:01Z")).unwrap();
        insert_log_event(&conn, &make_log("2", "vpn", "VPN connected", "2024-01-01T00:00:02Z")).unwrap();

        let filters = LogFilters {
            module: None,
            from: None,
            to: None,
            keyword: Some("quarantine".to_string()),
        };
        let results = get_log_events_filtered(&conn, &filters, 1).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].id, "1");
    }

    #[test]
    fn test_pagination_returns_correct_slice() {
        let conn = open_test_db();
        // Insert 55 records
        for i in 0..55u32 {
            let ts = format!("2024-01-01T00:{:02}:00Z", i);
            insert_log_event(
                &conn,
                &make_log(&i.to_string(), "src", "desc", &ts),
            )
            .unwrap();
        }
        let page1 = get_log_events_paginated(&conn, 1).unwrap();
        let page2 = get_log_events_paginated(&conn, 2).unwrap();
        assert_eq!(page1.len(), 50);
        assert_eq!(page2.len(), 5);
    }
}
