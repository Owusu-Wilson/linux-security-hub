use rusqlite::{Connection, Result as SqlResult, params};
use tauri::{AppHandle, Manager};
use crate::types::{Alert, LogRecord, LogFilters, Severity};
use std::sync::Mutex;

const PAGE_SIZE: i64 = 50;

/// Shared database connection managed by Tauri.
pub struct DbState(pub Mutex<Connection>);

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

    let version: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap_or(0);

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
        );

        CREATE TABLE IF NOT EXISTS network_usage (
            id              TEXT PRIMARY KEY,
            timestamp       TEXT NOT NULL,
            interface_name  TEXT NOT NULL DEFAULT 'unknown',
            connection_type TEXT NOT NULL DEFAULT 'unknown',
            ssid            TEXT,
            bytes_sent      INTEGER NOT NULL DEFAULT 0,
            bytes_received  INTEGER NOT NULL DEFAULT 0
        );",
    )?;

    if version < 1 {
        // Migrate old schema: add per-interface columns (ignore error if they already exist)
        let _ = conn.execute(
            "ALTER TABLE network_usage ADD COLUMN interface_name TEXT NOT NULL DEFAULT 'unknown'",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE network_usage ADD COLUMN connection_type TEXT NOT NULL DEFAULT 'unknown'",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE network_usage ADD COLUMN ssid TEXT",
            [],
        );
        // Remove old seeded fake data — real data was never collected in the old schema.
        let _ = conn.execute("DELETE FROM network_usage WHERE interface_name = 'unknown'", []);
        conn.execute("PRAGMA user_version = 1", [])?;
    }

    if version < 2 {
        conn.execute(
            "CREATE TABLE IF NOT EXISTS dns_block_entries (
                domain    TEXT PRIMARY KEY,
                category  TEXT NOT NULL DEFAULT 'custom',
                source    TEXT NOT NULL DEFAULT 'manual',
                enabled   INTEGER NOT NULL DEFAULT 1,
                added_at  TEXT NOT NULL
            )",
            [],
        )?;
        conn.execute("PRAGMA user_version = 2", [])?;
    }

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
// Network Usage CRUD
// ---------------------------------------------------------------------------

use crate::types::NetworkUsageAggregated;

pub fn insert_usage_record(conn: &Connection, record: &crate::types::NetworkUsageRecord) -> SqlResult<()> {
    conn.execute(
        "INSERT INTO network_usage (id, timestamp, interface_name, connection_type, ssid, bytes_sent, bytes_received)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            record.id,
            record.timestamp,
            record.interface_name,
            record.connection_type,
            record.ssid,
            record.bytes_sent,
            record.bytes_received,
        ],
    )?;
    Ok(())
}

pub fn get_all_usage_records(conn: &Connection) -> SqlResult<Vec<crate::types::NetworkUsageRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, timestamp, interface_name, connection_type, ssid, bytes_sent, bytes_received
         FROM network_usage ORDER BY timestamp ASC"
    )?;
    let records = stmt.query_map([], |row| {
        Ok(crate::types::NetworkUsageRecord {
            id: row.get(0)?,
            timestamp: row.get(1)?,
            interface_name: row.get(2)?,
            connection_type: row.get(3)?,
            ssid: row.get(4)?,
            bytes_sent: row.get(5)?,
            bytes_received: row.get(6)?,
        })
    })?.collect::<SqlResult<Vec<_>>>()?;
    Ok(records)
}

/// Filter records within the last N hours, then aggregate by hour label.
pub fn aggregate_by_hour(records: &[crate::types::NetworkUsageRecord]) -> (Vec<NetworkUsageAggregated>, u64, u64) {
    use chrono::{DateTime, Utc};
    use std::collections::BTreeMap;

    let now = Utc::now();
    let mut map: BTreeMap<String, (u64, u64)> = BTreeMap::new();

    for r in records {
        if let Ok(dt) = DateTime::parse_from_rfc3339(&r.timestamp) {
            let dt_utc = dt.with_timezone(&Utc);
            let age = now.signed_duration_since(dt_utc);
            if age.num_hours() >= 24 { continue; }
            let key = dt_utc.format("%H:00").to_string();
            let entry = map.entry(key).or_insert((0, 0));
            entry.0 += r.bytes_sent;
            entry.1 += r.bytes_received;
        }
    }

    let total_sent: u64 = map.values().map(|(s, _)| s).sum();
    let total_received: u64 = map.values().map(|(_, r)| r).sum();
    let data = map.into_iter()
        .map(|(label, (sent, recv))| NetworkUsageAggregated { label, bytes_sent: sent, bytes_received: recv })
        .collect();
    (data, total_sent, total_received)
}

/// Filter records within the last N days, then aggregate by day label.
pub fn aggregate_by_day(records: &[crate::types::NetworkUsageRecord], days: i64) -> (Vec<NetworkUsageAggregated>, u64, u64) {
    use chrono::{DateTime, Utc};
    use std::collections::BTreeMap;

    let now = Utc::now();
    let mut map: BTreeMap<String, (u64, u64)> = BTreeMap::new();

    for r in records {
        if let Ok(dt) = DateTime::parse_from_rfc3339(&r.timestamp) {
            let dt_utc = dt.with_timezone(&Utc);
            let age = now.signed_duration_since(dt_utc);
            if age.num_days() >= days { continue; }
            let key = dt_utc.format("%a %m/%d").to_string();
            let entry = map.entry(key).or_insert((0, 0));
            entry.0 += r.bytes_sent;
            entry.1 += r.bytes_received;
        }
    }

    let total_sent: u64 = map.values().map(|(s, _)| s).sum();
    let total_received: u64 = map.values().map(|(_, r)| r).sum();
    let data = map.into_iter()
        .map(|(label, (sent, recv))| NetworkUsageAggregated { label, bytes_sent: sent, bytes_received: recv })
        .collect();
    (data, total_sent, total_received)
}

/// Aggregate usage by connection type (and SSID for Wi-Fi) over the last N days.
pub fn aggregate_by_connection(
    records: &[crate::types::NetworkUsageRecord],
    days: i64,
) -> Vec<crate::types::ConnectionUsageSummary> {
    use chrono::{DateTime, Utc};
    use std::collections::HashMap;

    let now = Utc::now();
    let mut map: HashMap<(String, Option<String>), (u64, u64)> = HashMap::new();

    for r in records {
        if let Ok(dt) = DateTime::parse_from_rfc3339(&r.timestamp) {
            let dt_utc = dt.with_timezone(&Utc);
            let age = now.signed_duration_since(dt_utc);
            if age.num_days() >= days { continue; }
            let key = (r.connection_type.clone(), r.ssid.clone());
            let entry = map.entry(key).or_insert((0, 0));
            entry.0 += r.bytes_sent;
            entry.1 += r.bytes_received;
        }
    }

    let mut results: Vec<crate::types::ConnectionUsageSummary> = map
        .into_iter()
        .map(|((connection_type, ssid), (sent, recv))| crate::types::ConnectionUsageSummary {
            connection_type,
            ssid,
            total_sent: sent,
            total_received: recv,
        })
        .collect();

    // Sort by connection type, then by SSID
    results.sort_by(|a, b| {
        a.connection_type
            .cmp(&b.connection_type)
            .then_with(|| a.ssid.cmp(&b.ssid))
    });
    results
}

pub fn delete_network_usage(conn: &Connection) -> SqlResult<()> {
    conn.execute("DELETE FROM network_usage", [])?;
    Ok(())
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
// DNS Block CRUD
// ---------------------------------------------------------------------------

pub fn upsert_dns_block_entry(conn: &Connection, entry: &crate::types::DnsBlockEntry) -> SqlResult<()> {
    conn.execute(
        "INSERT INTO dns_block_entries (domain, category, source, enabled, added_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(domain) DO UPDATE SET
             category = excluded.category,
             source = excluded.source,
             enabled = excluded.enabled",
        params![
            entry.domain,
            entry.category,
            entry.source,
            entry.enabled as i32,
            entry.added_at,
        ],
    )?;
    Ok(())
}

pub fn get_dns_block_entries(conn: &Connection, category: Option<&str>, enabled_only: bool) -> SqlResult<Vec<crate::types::DnsBlockEntry>> {
    let mut sql = String::from(
        "SELECT domain, category, source, enabled, added_at FROM dns_block_entries WHERE 1=1"
    );
    let mut values: Vec<String> = Vec::new();
    if let Some(cat) = category {
        sql.push_str(" AND category = ?");
        values.push(cat.to_string());
    }
    if enabled_only {
        sql.push_str(" AND enabled = 1");
    }
    sql.push_str(" ORDER BY domain");

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(values.iter()), |row| {
        Ok(crate::types::DnsBlockEntry {
            domain: row.get(0)?,
            category: row.get(1)?,
            source: row.get(2)?,
            enabled: row.get::<_, i32>(3)? != 0,
            added_at: row.get(4)?,
        })
    })?;
    rows.collect()
}

pub fn get_dns_block_categories(conn: &Connection) -> SqlResult<Vec<crate::types::DnsBlockCategory>> {
    let mut stmt = conn.prepare(
        "SELECT category, COUNT(*) as cnt, SUM(enabled) as active
         FROM dns_block_entries
         GROUP BY category
         ORDER BY category"
    )?;
    let rows = stmt.query_map([], |row| {
        let cat: String = row.get(0)?;
        let count: u32 = row.get(1)?;
        let active: i64 = row.get(2)?;
        let (name, description) = match cat.as_str() {
            "ads" => ("Ads", "Advertising and pop-up domains"),
            "malware" => ("Malware", "Known malicious and phishing domains"),
            "tracking" => ("Tracking", "Analytics and tracking domains"),
            "social" => ("Social", "Social media tracking and widgets"),
            "nsfw" => ("NSFW", "Adult content domains"),
            "custom" => ("Custom", "Manually added domains"),
            _ => ("Other", "Uncategorized blocked domains"),
        };
        Ok(crate::types::DnsBlockCategory {
            id: cat.clone(),
            name: name.to_string(),
            description: description.to_string(),
            enabled: active > 0,
            count,
        })
    })?;
    rows.collect()
}

pub fn set_dns_category_enabled(conn: &Connection, category: &str, enabled: bool) -> SqlResult<()> {
    conn.execute(
        "UPDATE dns_block_entries SET enabled = ?1 WHERE category = ?2",
        params![enabled as i32, category],
    )?;
    Ok(())
}

pub fn set_dns_entry_enabled(conn: &Connection, domain: &str, enabled: bool) -> SqlResult<()> {
    conn.execute(
        "UPDATE dns_block_entries SET enabled = ?1 WHERE domain = ?2",
        params![enabled as i32, domain],
    )?;
    Ok(())
}

/// Enable or disable many domains atomically, so a bulk pause/resume can never
/// leave the database half-updated.
pub fn set_dns_entries_enabled(
    conn: &Connection,
    domains: &[String],
    enabled: bool,
) -> SqlResult<()> {
    let tx = conn.unchecked_transaction()?;
    {
        let mut stmt =
            tx.prepare("UPDATE dns_block_entries SET enabled = ?1 WHERE domain = ?2")?;
        for domain in domains {
            stmt.execute(params![enabled as i32, domain])?;
        }
    }
    tx.commit()
}

pub fn delete_dns_block_entry(conn: &Connection, domain: &str) -> SqlResult<()> {
    conn.execute(
        "DELETE FROM dns_block_entries WHERE domain = ?1",
        params![domain],
    )?;
    Ok(())
}

pub fn get_dns_block_enabled_count(conn: &Connection) -> SqlResult<u32> {
    let count: u32 = conn.query_row(
        "SELECT COUNT(*) FROM dns_block_entries WHERE enabled = 1",
        [],
        |row| row.get(0),
    )?;
    Ok(count)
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
    fn test_set_dns_entries_enabled_updates_only_listed_domains() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE dns_block_entries (
                domain   TEXT PRIMARY KEY,
                category TEXT NOT NULL,
                source   TEXT NOT NULL,
                enabled  INTEGER NOT NULL DEFAULT 1,
                added_at TEXT NOT NULL
            );
            INSERT INTO dns_block_entries VALUES
                ('a.example', 'ads', 'manual', 1, '2024-01-01'),
                ('b.example', 'ads', 'manual', 1, '2024-01-01'),
                ('c.example', 'ads', 'manual', 0, '2024-01-01');",
        )
        .unwrap();

        let domains = vec!["a.example".to_string(), "c.example".to_string()];
        set_dns_entries_enabled(&conn, &domains, false).unwrap();
        let enabled: Vec<(String, i32)> = conn
            .prepare("SELECT domain, enabled FROM dns_block_entries ORDER BY domain")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<SqlResult<_>>()
            .unwrap();
        assert_eq!(
            enabled,
            vec![
                ("a.example".to_string(), 0),
                ("b.example".to_string(), 1),
                ("c.example".to_string(), 0),
            ]
        );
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
