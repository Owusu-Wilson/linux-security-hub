use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use chrono::Utc;
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Emitter, Manager};
use uuid::Uuid;

use crate::db::{self, insert_log_event};
use crate::types::{
    IntegrityCheckResult, LogRecord, QuarantineEntry, ScanProgress, ScanResult, Severity,
    ThreatEntry,
};

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

fn quarantine_dir(app: &AppHandle) -> PathBuf {
    app.path()
        .app_data_dir()
        .expect("failed to resolve app data dir")
        .join("quarantine")
}

fn manifest_path(app: &AppHandle) -> PathBuf {
    quarantine_dir(app).join("manifest.json")
}

fn baselines_dir(app: &AppHandle) -> PathBuf {
    app.path()
        .app_data_dir()
        .expect("failed to resolve app data dir")
        .join("baselines")
}

// ---------------------------------------------------------------------------
// Manifest helpers
// ---------------------------------------------------------------------------

fn read_manifest(app: &AppHandle) -> Result<Vec<QuarantineEntry>, String> {
    let path = manifest_path(app);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let data = fs::read_to_string(&path).map_err(|e| format!("io_error:{e}"))?;
    serde_json::from_str(&data).map_err(|e| format!("parse_error:{e}"))
}

fn write_manifest(app: &AppHandle, entries: &[QuarantineEntry]) -> Result<(), String> {
    let dir = quarantine_dir(app);
    fs::create_dir_all(&dir).map_err(|e| format!("io_error:{e}"))?;
    let path = manifest_path(app);
    let data = serde_json::to_string_pretty(entries).map_err(|e| format!("parse_error:{e}"))?;
    fs::write(&path, data).map_err(|e| format!("io_error:{e}"))
}

// ---------------------------------------------------------------------------
// Clamscan output parser (also used by property tests)
// ---------------------------------------------------------------------------

/// Parse the final summary block of a `clamscan` run.
///
/// Returns `(scanned_count, threats)`.  The summary lines look like:
/// ```text
/// Infected files: 2
/// Scanned files: 1234
/// ```
pub fn parse_clamscan_output(output: &str) -> (u32, Vec<ThreatEntry>) {
    let mut scanned_count: u32 = 0;
    let mut threats: Vec<ThreatEntry> = Vec::new();

    for line in output.lines() {
        let line = line.trim();

        // Threat lines: "/path/to/file: ThreatName FOUND"
        if line.ends_with("FOUND") {
            if let Some(colon_pos) = line.find(": ") {
                let file_path = line[..colon_pos].to_string();
                let rest = &line[colon_pos + 2..];
                // rest is "ThreatName FOUND"
                let threat_name = rest
                    .strip_suffix(" FOUND")
                    .unwrap_or(rest)
                    .to_string();
                threats.push(ThreatEntry {
                    file_path,
                    threat_name,
                });
            }
        }

        // Summary line: "Scanned files: N"
        if let Some(rest) = line.strip_prefix("Scanned files:") {
            if let Ok(n) = rest.trim().parse::<u32>() {
                scanned_count = n;
            }
        }
    }

    (scanned_count, threats)
}

// ---------------------------------------------------------------------------
// Tauri commands
// ---------------------------------------------------------------------------

/// Spawn `clamscan --recursive <path>`, stream `scan_progress` events, and
/// emit `scan_complete` when done.  Returns immediately after spawning.
///
/// Returns `Err("tool_unavailable:clamscan")` if the binary is not found.
#[tauri::command]
pub fn start_file_scan(app: AppHandle, path: String) -> Result<(), String> {
    // Check availability before spawning
    let which = Command::new("which")
        .arg("clamscan")
        .output()
        .map_err(|e| format!("io_error:{e}"))?;

    if !which.status.success() {
        return Err("tool_unavailable:clamscan".to_string());
    }

    // Spawn clamscan and stream output in a background thread so the command
    // returns immediately to the frontend.
    std::thread::spawn(move || {
        let mut child = match Command::new("clamscan")
            .args(["--recursive", "--stdout", &path])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => {
                let _ = app.emit("scan_complete", ScanResult {
                    scanned_count: 0,
                    threat_count: 0,
                    threats: vec![],
                    completed_at: Utc::now().to_rfc3339(),
                });
                return;
            }
        };

        let stdout = child.stdout.take().expect("stdout not captured");
        let reader = BufReader::new(stdout);

        let mut scanned_files: u32 = 0;
        let mut all_output = String::new();

        for line in reader.lines().flatten() {
            all_output.push_str(&line);
            all_output.push('\n');

            // Emit progress for every scanned file line
            if line.contains(": ") && !line.starts_with("-------") {
                scanned_files += 1;
                let current_file = line
                    .split(": ")
                    .next()
                    .unwrap_or("")
                    .to_string();
                let _ = app.emit(
                    "scan_progress",
                    ScanProgress {
                        scanned_files,
                        current_file,
                    },
                );
            }
        }

        let _ = child.wait();

        let (final_scanned, threats) = parse_clamscan_output(&all_output);
        // Use the summary count if available, otherwise fall back to our counter
        let scanned_count = if final_scanned > 0 {
            final_scanned
        } else {
            scanned_files
        };

        let result = ScanResult {
            scanned_count,
            threat_count: threats.len() as u32,
            threats,
            completed_at: Utc::now().to_rfc3339(),
        };

        let _ = app.emit("scan_complete", result);
    });

    Ok(())
}

/// Return the current quarantine manifest entries.
#[tauri::command]
pub async fn get_quarantine_list(app: AppHandle) -> Result<Vec<QuarantineEntry>, String> {
    tokio::task::spawn_blocking(move || {
        read_manifest(&app)
    }).await.map_err(|e| format!("join_error:{e}"))?
}

/// Move `file_path` into the Quarantine_Store, set permissions to 000, and
/// record the entry in the manifest.  Logs the event to the DB.
#[tauri::command]
pub async fn quarantine_file(app: AppHandle, file_path: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
    let src = PathBuf::from(&file_path);
    if !src.exists() {
        return Err(format!("io_error:file not found: {file_path}"));
    }

    let qdir = quarantine_dir(&app);
    fs::create_dir_all(&qdir).map_err(|e| format!("io_error:{e}"))?;

    let entry_id = Uuid::new_v4().to_string();
    let dest = qdir.join(&entry_id);

    fs::rename(&src, &dest).map_err(|e| format!("io_error:{e}"))?;

    // chmod 000
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o000))
        .map_err(|e| format!("io_error:{e}"))?;

    let entry = QuarantineEntry {
        id: entry_id,
        original_path: file_path.clone(),
        quarantined_at: Utc::now().to_rfc3339(),
        threat_name: None,
    };

    let mut entries = read_manifest(&app)?;
    entries.push(entry);
    write_manifest(&app, &entries)?;

    // Log to DB
    log_event(
        &app,
        Severity::Info,
        &format!("File quarantined: {file_path}"),
    );

    Ok(())
    }).await.map_err(|e| format!("join_error:{e}"))?
}

/// Move a quarantined file back to its original path, restore permissions
/// (644), and remove it from the manifest.  Logs the event to the DB.
#[tauri::command]
pub async fn restore_quarantine(app: AppHandle, entry_id: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
    let mut entries = read_manifest(&app)?;
    let pos = entries
        .iter()
        .position(|e| e.id == entry_id)
        .ok_or_else(|| format!("io_error:entry not found: {entry_id}"))?;

    let entry = entries.remove(pos);
    let qdir = quarantine_dir(&app);
    let src = qdir.join(&entry.id);
    let dest = PathBuf::from(&entry.original_path);

    // Restore permissions so we can move the file
    let _ = fs::set_permissions(&src, fs::Permissions::from_mode(0o644));

    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("io_error:{e}"))?;
    }

    fs::rename(&src, &dest).map_err(|e| format!("io_error:{e}"))?;

    write_manifest(&app, &entries)?;

    log_event(
        &app,
        Severity::Info,
        &format!("File restored from quarantine: {}", entry.original_path),
    );

    Ok(())
    }).await.map_err(|e| format!("join_error:{e}"))?
}

/// Permanently delete a quarantined file and remove it from the manifest.
/// Logs the event to the DB.
#[tauri::command]
pub async fn delete_quarantine(app: AppHandle, entry_id: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
    let mut entries = read_manifest(&app)?;
    let pos = entries
        .iter()
        .position(|e| e.id == entry_id)
        .ok_or_else(|| format!("io_error:entry not found: {entry_id}"))?;

    let entry = entries.remove(pos);
    let qdir = quarantine_dir(&app);
    let file_path = qdir.join(&entry.id);

    if file_path.exists() {
        // Restore read permission so we can delete
        let _ = fs::set_permissions(&file_path, fs::Permissions::from_mode(0o600));
        fs::remove_file(&file_path).map_err(|e| format!("io_error:{e}"))?;
    }

    write_manifest(&app, &entries)?;

    log_event(
        &app,
        Severity::Info,
        &format!("Quarantined file deleted: {}", entry.original_path),
    );

    Ok(())
    }).await.map_err(|e| format!("join_error:{e}"))?
}

// ---------------------------------------------------------------------------
// Integrity baseline helpers
// ---------------------------------------------------------------------------

/// Compute a stable identifier for a directory path (used as the baseline
/// filename).
fn dir_hash(directory: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(directory.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// SHA-256 hash a single file.  Returns `None` on read error.
fn hash_file(path: &Path) -> Option<String> {
    let data = fs::read(path).ok()?;
    let mut hasher = Sha256::new();
    hasher.update(&data);
    Some(format!("{:x}", hasher.finalize()))
}

/// Walk `directory` and return a map of relative-path → SHA-256 hash for
/// every regular file found.
pub fn hash_directory(directory: &str) -> HashMap<String, String> {
    let base = Path::new(directory);
    let mut map = HashMap::new();
    hash_dir_recursive(base, base, &mut map);
    map
}

fn hash_dir_recursive(base: &Path, current: &Path, map: &mut HashMap<String, String>) {
    let entries = match fs::read_dir(current) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            hash_dir_recursive(base, &path, map);
        } else if path.is_file() {
            if let Some(hash) = hash_file(&path) {
                let rel = path
                    .strip_prefix(base)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .to_string();
                map.insert(rel, hash);
            }
        }
    }
}

/// Compute SHA-256 hashes of all files in `directory` and persist them as the
/// Integrity_Baseline at `~/.local/share/linux-security-center/baselines/<dir-hash>.json`.
#[tauri::command]
pub async fn set_integrity_baseline(app: AppHandle, directory: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
    let hashes = hash_directory(&directory);
    let bdir = baselines_dir(&app);
    fs::create_dir_all(&bdir).map_err(|e| format!("io_error:{e}"))?;

    let baseline_path = bdir.join(format!("{}.json", dir_hash(&directory)));
    let data = serde_json::to_string_pretty(&hashes).map_err(|e| format!("parse_error:{e}"))?;
    fs::write(&baseline_path, data).map_err(|e| format!("io_error:{e}"))
    }).await.map_err(|e| format!("join_error:{e}"))?
}

/// Recompute hashes for `directory`, diff against the stored baseline, log
/// the result to the DB, and return an `IntegrityCheckResult`.
#[tauri::command]
pub async fn run_integrity_check(app: AppHandle, directory: String) -> Result<IntegrityCheckResult, String> {
    tokio::task::spawn_blocking(move || {
    let bdir = baselines_dir(&app);
    let baseline_path = bdir.join(format!("{}.json", dir_hash(&directory)));

    if !baseline_path.exists() {
        return Err(format!(
            "io_error:no baseline found for directory: {directory}"
        ));
    }

    let baseline_data =
        fs::read_to_string(&baseline_path).map_err(|e| format!("io_error:{e}"))?;
    let baseline: HashMap<String, String> =
        serde_json::from_str(&baseline_data).map_err(|e| format!("parse_error:{e}"))?;

    let current = hash_directory(&directory);

    let mut added_files: Vec<String> = Vec::new();
    let mut modified_files: Vec<String> = Vec::new();
    let mut deleted_files: Vec<String> = Vec::new();

    // Files in current but not in baseline → added
    // Files in both but hash differs → modified
    for (path, hash) in &current {
        match baseline.get(path) {
            None => added_files.push(path.clone()),
            Some(old_hash) if old_hash != hash => modified_files.push(path.clone()),
            _ => {}
        }
    }

    // Files in baseline but not in current → deleted
    for path in baseline.keys() {
        if !current.contains_key(path) {
            deleted_files.push(path.clone());
        }
    }

    added_files.sort();
    modified_files.sort();
    deleted_files.sort();

    let checked_at = Utc::now().to_rfc3339();

    let result = IntegrityCheckResult {
        directory: directory.clone(),
        added_files: added_files.clone(),
        modified_files: modified_files.clone(),
        deleted_files: deleted_files.clone(),
        checked_at: checked_at.clone(),
    };

    // Log to DB
    let summary = format!(
        "Integrity check for {directory}: {} added, {} modified, {} deleted",
        added_files.len(),
        modified_files.len(),
        deleted_files.len()
    );
    log_event(&app, Severity::Info, &summary);

    Ok(result)
    }).await.map_err(|e| format!("join_error:{e}"))?
}

// ---------------------------------------------------------------------------
// Internal logging helper
// ---------------------------------------------------------------------------

fn log_event(app: &AppHandle, severity: Severity, description: &str) {
    let state = app.state::<db::DbState>();
    let lock_result = state.0.lock();
    if let Ok(conn) = lock_result {
        let record = LogRecord {
            id: Uuid::new_v4().to_string(),
            severity,
            source_module: "file_security".to_string(),
            description: description.to_string(),
            timestamp: Utc::now().to_rfc3339(),
        };
        let _ = insert_log_event(&conn, &record);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // parse_clamscan_output unit tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_clean_scan() {
        let output = "\
----------- SCAN SUMMARY -----------
Known viruses: 8686640
Engine version: 0.103.11
Scanned directories: 1
Scanned files: 42
Infected files: 0
Data scanned: 0.10 MB
";
        let (count, threats) = parse_clamscan_output(output);
        assert_eq!(count, 42);
        assert!(threats.is_empty());
    }

    #[test]
    fn test_parse_scan_with_threats() {
        let output = "\
/home/user/evil.sh: Eicar-Test-Signature FOUND
/tmp/malware.bin: Win.Trojan.Agent FOUND
----------- SCAN SUMMARY -----------
Scanned files: 100
Infected files: 2
";
        let (count, threats) = parse_clamscan_output(output);
        assert_eq!(count, 100);
        assert_eq!(threats.len(), 2);
        assert_eq!(threats[0].file_path, "/home/user/evil.sh");
        assert_eq!(threats[0].threat_name, "Eicar-Test-Signature");
        assert_eq!(threats[1].file_path, "/tmp/malware.bin");
        assert_eq!(threats[1].threat_name, "Win.Trojan.Agent");
    }

    #[test]
    fn test_parse_empty_output() {
        let (count, threats) = parse_clamscan_output("");
        assert_eq!(count, 0);
        assert!(threats.is_empty());
    }

    #[test]
    fn test_threat_count_matches_threats_vec() {
        let output = "\
/a: ThreatA FOUND
/b: ThreatB FOUND
/c: ThreatC FOUND
Scanned files: 50
";
        let (scanned, threats) = parse_clamscan_output(output);
        assert_eq!(scanned, 50);
        assert_eq!(threats.len(), 3);
    }

    // -----------------------------------------------------------------------
    // hash_directory unit tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_hash_directory_empty() {
        let dir = tempfile::tempdir().unwrap();
        let map = hash_directory(dir.path().to_str().unwrap());
        assert!(map.is_empty());
    }

    #[test]
    fn test_hash_directory_single_file() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("test.txt");
        fs::write(&file_path, b"hello").unwrap();

        let map = hash_directory(dir.path().to_str().unwrap());
        assert_eq!(map.len(), 1);
        assert!(map.contains_key("test.txt"));
    }

    #[test]
    fn test_hash_changes_when_file_modified() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("data.txt");
        fs::write(&file_path, b"original").unwrap();

        let map1 = hash_directory(dir.path().to_str().unwrap());
        let hash1 = map1["data.txt"].clone();

        fs::write(&file_path, b"modified").unwrap();
        let map2 = hash_directory(dir.path().to_str().unwrap());
        let hash2 = map2["data.txt"].clone();

        assert_ne!(hash1, hash2);
    }

    // -----------------------------------------------------------------------
    // Manifest helpers unit tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_dir_hash_is_deterministic() {
        let h1 = dir_hash("/home/user/docs");
        let h2 = dir_hash("/home/user/docs");
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_dir_hash_differs_for_different_paths() {
        let h1 = dir_hash("/home/user/docs");
        let h2 = dir_hash("/home/user/other");
        assert_ne!(h1, h2);
    }
}
