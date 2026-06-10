use crate::db::{self, aggregate_by_day, aggregate_by_hour, aggregate_by_connection, delete_network_usage, get_all_usage_records, insert_usage_record};
use crate::types::{ActiveConnection, DnsBlockEntry, DnsBlockStats, FirewallStatus, NetworkDevice, NetworkInfo, NetworkInterfaceStats, NetworkUsageStats, NmapPort, NmapResult, OpenPort};
use rusqlite::Connection;
use chrono::Utc;
use oui_data::lookup;
use std::collections::HashMap;
use std::fs;
use std::process::Command;
use tauri::{AppHandle, Manager};

const LSC_MARKER: &str = "# lsc-managed";
const HOSTS_PATH: &str = "/etc/hosts";

// ── Device Type Classification ───────────────────────────────────────────────

fn classify_by_vendor(vendor: &str) -> String {
    let v = vendor.to_lowercase();
    match () {
        // Laptop / Desktop
        _ if v.contains("intel")                          => "Laptop/Desktop".into(),
        _ if v.contains("dell")                           => "Laptop/Desktop".into(),
        _ if v.contains("lenovo")                         => "Laptop/Desktop".into(),
        _ if v.contains("hewlett packard")
            || v.contains("hp inc")
            || v.contains("hp, inc")                      => "Laptop/Desktop".into(),
        _ if v.contains("acer")                           => "Laptop/Desktop".into(),
        _ if v.contains("microsoft") && !v.contains("xbox") => "Laptop/Desktop".into(),
        _ if v.contains("asus") && !v.contains("network") => "Laptop/Desktop".into(),

        // Phone / Tablet
        _ if v.contains("apple")                          => "Phone/Tablet".into(),
        _ if v.contains("samsung") && !v.contains("print") => "Phone/Tablet".into(),
        _ if v.contains("google") && !v.contains("nest")  => "Phone/Chromecast".into(),
        _ if v.contains("oneplus")                        => "Phone".into(),
        _ if v.contains("lg electronics")                 => "Phone/TV".into(),
        _ if v.contains("nokia")                          => "Phone".into(),
        _ if v.contains("xiaomi") && !v.contains("router")  => "Phone/IoT".into(),
        _ if v.contains("oppo") || v.contains("vivo")     => "Phone".into(),
        _ if v.contains("huawei") && !v.contains("router") => "Phone".into(),
        _ if v.contains("sony mobile")                    => "Phone".into(),
        _ if v.contains("motorola")                       => "Phone".into(),
        _ if v.contains("htc")                            => "Phone".into(),

        // Router / Access Point / Network Equipment
        _ if v.contains("tp-link") || v.contains("tplink") => "Router/AP".into(),
        _ if v.contains("netgear")                        => "Router/AP".into(),
        _ if v.contains("asus") && v.contains("network")  => "Router/AP".into(),
        _ if v.contains("linksys")                        => "Router/AP".into(),
        _ if v.contains("d-link") || v.contains("dlink")  => "Router/AP".into(),
        _ if v.contains("cisco")                          => "Network Equipment".into(),
        _ if v.contains("ubiquiti")                       => "Network Equipment".into(),
        _ if v.contains("mikrotik")                       => "Network Equipment".into(),
        _ if v.contains("huawei") && v.contains("router") => "Network Equipment".into(),
        _ if v.contains("aruba")                          => "Network Equipment".into(),
        _ if v.contains("juniper")                        => "Network Equipment".into(),
        _ if v.contains("ruijie")                         => "Network Equipment".into(),
        _ if v.contains("meraki")                         => "Network Equipment".into(),
        _ if v.contains("zyxel")                          => "Router/AP".into(),

        // Printer
        _ if v.contains("canon")
            || v.contains("epson")
            || v.contains("brother")
            || v.contains("hp") && v.contains("print")
            || v.contains("kyocera")
            || v.contains("xerox")
            || v.contains("ricoh")
            || v.contains("samsung") && v.contains("print") => "Printer".into(),

        // IoT / Smart Home / SBC
        _ if v.contains("raspberry")                      => "IoT/SBC".into(),
        _ if v.contains("amazon")                         => "IoT/Alexa".into(),
        _ if v.contains("google") && v.contains("nest")   => "IoT/Home".into(),
        _ if v.contains("xiaomi") && v.contains("router")  => "Router/AP".into(),
        _ if v.contains("philips") && v.contains("light")  => "IoT/Lighting".into(),
        _ if v.contains("hue")                            => "IoT/Lighting".into(),
        _ if v.contains("lutron")                         => "IoT/Lighting".into(),
        _ if v.contains("ecobee")                         => "IoT/Thermostat".into(),
        _ if v.contains("nest")                           => "IoT/Home".into(),
        _ if v.contains("ring")                           => "IoT/Camera".into(),
        _ if v.contains("arlo")                           => "IoT/Camera".into(),
        _ if v.contains("wyze")                           => "IoT/Camera".into(),
        _ if v.contains("arlo")                           => "IoT/Camera".into(),
        _ if v.contains("sonos")                          => "IoT/Speaker".into(),
        _ if v.contains("roku")                           => "IoT/Streamer".into(),

        // Gaming / Entertainment
        _ if v.contains("sony interactive")
            || v.contains("playstation")                  => "Gaming Console".into(),
        _ if v.contains("nintendo")                       => "Gaming Console".into(),
        _ if v.contains("xbox")                           => "Gaming Console".into(),
        _ if v.contains("microsoft") && v.contains("xbox") => "Gaming Console".into(),
        _ if v.contains("lg electronics")
            && (v.contains("tv") || v.contains("display")) => "Smart TV".into(),
        _ if v.contains("samsung") && v.contains("tv")    => "Smart TV".into(),
        _ if v.contains("vizio")                          => "Smart TV".into(),
        _ if v.contains("hisense")                        => "Smart TV".into(),
        _ if v.contains("tcl")                            => "Smart TV".into(),

        _                                                 => "Unknown".into(),
    }
}

fn resolve_vendor_and_type(mac: &str) -> (Option<String>, Option<String>) {
    match lookup(mac) {
        Some(record) => {
            let vendor = record.organization().to_string();
            let device_type = classify_by_vendor(&vendor);
            (Some(vendor), Some(device_type))
        }
        None => (None, None),
    }
}

// ── Network Devices ──────────────────────────────────────────────────────────

/// Parse a single `arp -a` line, e.g.:
///   gateway (192.168.1.1) at aa:bb:cc:dd:ee:ff [ether] on eth0
fn parse_arp_line(line: &str) -> Option<NetworkDevice> {
    // Extract IP between '(' and ')'
    let ip_start = line.find('(')? + 1;
    let ip_end = line.find(')')?;
    let ip = line[ip_start..ip_end].trim().to_string();
    if ip.is_empty() {
        return None;
    }

    let hostname = line.split_whitespace().next().unwrap_or("").to_string();

    // Extract MAC after " at "
    let mac = if let Some(at_pos) = line.find(" at ") {
        let after_at = line[at_pos + 4..].trim();
        let mac_candidate = after_at.split_whitespace().next().unwrap_or("");
        if mac_candidate.contains(':') {
            Some(mac_candidate.to_string())
        } else {
            None
        }
    } else {
        None
    };

    let (vendor, device_type) = mac
        .as_deref()
        .map(resolve_vendor_and_type)
        .unwrap_or((None, None));

    Some(NetworkDevice {
        ip,
        hostname,
        mac_address: mac,
        vendor,
        device_type,
    })
}

/// Parse a single `ip neigh` line, e.g.:
///   192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
fn parse_ip_neigh_line(line: &str) -> Option<NetworkDevice> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.is_empty() {
        return None;
    }

    let ip = parts[0].to_string();

    // Basic IP validation
    if !ip.contains('.') && !ip.contains(':') {
        return None;
    }

    // Find MAC via "lladdr" keyword
    let mac = parts
        .windows(2)
        .find(|w| w[0] == "lladdr")
        .map(|w| w[1].to_string());

    let (vendor, device_type) = mac
        .as_deref()
        .map(resolve_vendor_and_type)
        .unwrap_or((None, None));

    Some(NetworkDevice {
        ip,
        hostname: String::new(),
        mac_address: mac,
        vendor,
        device_type,
    })
}

pub fn parse_arp_output(output: &str) -> Vec<NetworkDevice> {
    output
        .lines()
        .filter_map(|line| parse_arp_line(line))
        .collect()
}

pub fn parse_ip_neigh_output(output: &str) -> Vec<NetworkDevice> {
    output
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|line| parse_ip_neigh_line(line))
        .collect()
}

#[tauri::command]
pub async fn get_network_devices() -> Result<Vec<NetworkDevice>, String> {
    tokio::task::spawn_blocking(|| {
    let mut devices: Vec<NetworkDevice> = Vec::new();
    let mut seen_ips = std::collections::HashSet::new();

    // Run arp -a
    match Command::new("arp").arg("-a").output() {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for dev in parse_arp_output(&stdout) {
                if seen_ips.insert(dev.ip.clone()) {
                    devices.push(dev);
                }
            }
        }
        Err(e) => {
            return Err(format!("io_error:arp: {}", e));
        }
    }

    // Run ip neigh
    match Command::new("ip").arg("neigh").output() {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for dev in parse_ip_neigh_output(&stdout) {
                if seen_ips.insert(dev.ip.clone()) {
                    devices.push(dev);
                }
            }
        }
        Err(_) => {
            // ip neigh is supplementary; ignore if unavailable
        }
    }

    Ok(devices)
    }).await.map_err(|e| format!("join_error:{e}"))?
}

// ── Active Connections ───────────────────────────────────────────────────────

/// Parse `ss -tunap` output.
/// Columns: Netid  State  Recv-Q  Send-Q  Local  Peer  [Process]
pub fn parse_ss_tunap_output(output: &str) -> Vec<ActiveConnection> {
    let mut connections = Vec::new();

    for line in output.lines() {
        let line = line.trim();
        if line.starts_with("Netid") || line.is_empty() {
            continue;
        }

        let parts: Vec<&str> = line.split_whitespace().collect();
        // Need at least: Netid State Recv-Q Send-Q Local Peer
        if parts.len() < 6 {
            continue;
        }

        let protocol       = parts[0].to_string();
        let state          = parts[1].to_string();
        let local_address  = parts[4].to_string();
        let remote_address = parts[5].to_string();
        let process_name   = extract_process_name(line);

        connections.push(ActiveConnection {
            protocol,
            local_address,
            remote_address,
            state,
            process_name,
        });
    }

    connections
}

fn extract_process_name(line: &str) -> String {
    // Pattern: users:(("process_name",pid=...,fd=...))
    if let Some(pos) = line.find("users:((\"") {
        let after = &line[pos + 9..];
        if let Some(end) = after.find('"') {
            return after[..end].to_string();
        }
    }

    // Some versions omit the quotes: users:((name,pid=...))
    if let Some(pos) = line.find("users:((") {
        let after = &line[pos + 8..];
        if let Some(end) = after.find(',') {
            return after[..end].trim_matches('"').to_string();
        }
    }

    String::new()
}

#[tauri::command]
pub async fn get_active_connections() -> Result<Vec<ActiveConnection>, String> {
    tokio::task::spawn_blocking(|| {
    let out = Command::new("ss")
        .args(["-tunap"])
        .output()
        .map_err(|e| format!("io_error:ss: {}", e))?;

    let stdout = String::from_utf8_lossy(&out.stdout);
    Ok(parse_ss_tunap_output(&stdout))
    }).await.map_err(|e| format!("join_error:{e}"))?
}

// ── Open Ports ───────────────────────────────────────────────────────────────

/// Parse `ss -tlnp` output.
/// Columns: State  Recv-Q  Send-Q  Local  Peer  [Process]
pub fn parse_ss_tlnp_output(output: &str) -> Vec<OpenPort> {
    let mut ports = Vec::new();

    for line in output.lines() {
        let line = line.trim();
        if line.starts_with("State") || line.starts_with("Netid") || line.is_empty() {
            continue;
        }

        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }

        let local_address = parts[3];
        let port_num = extract_port(local_address);
        if port_num == 0 {
            continue;
        }

        let process_name = extract_process_name(line);

        ports.push(OpenPort {
            port: port_num,
            protocol: "tcp".to_string(),
            process_name,
        });
    }

    ports
}

fn extract_port(addr: &str) -> u16 {
    // Handles "0.0.0.0:22", "[::]:22", "*:22"
    if let Some(colon_pos) = addr.rfind(':') {
        let port_str = &addr[colon_pos + 1..];
        port_str.parse::<u16>().unwrap_or(0)
    } else {
        0
    }
}

#[tauri::command]
pub async fn get_open_ports() -> Result<Vec<OpenPort>, String> {
    tokio::task::spawn_blocking(|| {
    let out = Command::new("ss")
        .args(["-tlnp"])
        .output()
        .map_err(|e| format!("io_error:ss: {}", e))?;

    let stdout = String::from_utf8_lossy(&out.stdout);
    Ok(parse_ss_tlnp_output(&stdout))
    }).await.map_err(|e| format!("join_error:{e}"))?
}

// ── Current Network Info ─────────────────────────────────────────────────────

fn classify_interface(name: &str) -> &'static str {
    if name.starts_with("wlan") || name.starts_with("wlp") || name.starts_with("wlx") {
        "wifi"
    } else if name.starts_with("eth")
        || name.starts_with("enp")
        || name.starts_with("ens")
        || name.starts_with("enx")
        || name.starts_with("eno")
    {
        "ethernet"
    } else {
        "other"
    }
}

#[tauri::command]
pub async fn get_network_info() -> Result<NetworkInfo, String> {
    tokio::task::spawn_blocking(|| {
    // Step 1: find the default-route interface
    let route_out = Command::new("ip")
        .args(["route", "show", "default"])
        .output()
        .map_err(|e| format!("io_error:ip route: {}", e))?;

    let route_str = String::from_utf8_lossy(&route_out.stdout);

    let iface = route_str
        .split_whitespace()
        .skip_while(|&w| w != "dev")
        .nth(1)
        .ok_or_else(|| "no_default_route".to_string())?
        .to_string();

    // Step 2: get the IP address for that interface
    let addr_out = Command::new("ip")
        .args(["addr", "show", &iface])
        .output()
        .map_err(|e| format!("io_error:ip addr: {}", e))?;

    let addr_str = String::from_utf8_lossy(&addr_out.stdout);

    let ip = addr_str
        .lines()
        .map(|l| l.trim())
        .find(|l| l.starts_with("inet "))
        .and_then(|l| l.split_whitespace().nth(1))
        .map(|a| a.split('/').next().unwrap_or(a).to_string())
        .unwrap_or_default();

    // Step 3: classify by interface name prefix
    let conn_type = classify_interface(&iface);

    Ok(NetworkInfo {
        interface_name: iface.clone(),
        connection_type: conn_type.to_string(),
        network_name: iface,
        ip_address: ip,
    })
    }).await.map_err(|e| format!("join_error:{e}"))?
}

// ── Firewall ─────────────────────────────────────────────────────────────────

#[tauri::command]
pub async fn toggle_firewall(enable: bool) -> Result<FirewallStatus, String> {
    tokio::task::spawn_blocking(move || {
    let arg = if enable { "enable" } else { "disable" };
    let result = Command::new("ufw").arg(arg).output();

    match result {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err("tool_unavailable:ufw".to_string())
        }
        Err(e) => Err(format!("io_error:ufw: {}", e)),
        Ok(_)  => Ok(FirewallStatus { enabled: enable }),
    }
    }).await.map_err(|e| format!("join_error:{e}"))?
}

// ── DNS Block List ────────────────────────────────────────────────────────────

const DNSMASQ_CONF_DIR: &str = "/etc/dnsmasq.d";
const DNSMASQ_CONF_FILE: &str = "/etc/dnsmasq.d/lsc-dns-block.conf";

fn read_hosts() -> Result<String, String> {
    fs::read_to_string(HOSTS_PATH).map_err(|e| format!("io_error:hosts: {}", e))
}

fn is_dnsmasq_available() -> bool {
    Command::new("which")
        .arg("dnsmasq")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn dnsmasq_mode() -> &'static str {
    if is_dnsmasq_available() {
        "dnsmasq"
    } else {
        "hosts"
    }
}

/// Check if we can write to the target DNS file/directory without elevation.
fn has_dns_write_access() -> bool {
    if is_dnsmasq_available() {
        // Check if /etc/dnsmasq.d is writable
        std::fs::metadata(DNSMASQ_CONF_DIR)
            .map(|m| m.permissions().readonly() == false)
            .unwrap_or(false)
    } else {
        // /etc/hosts is never writable without root
        false
    }
}

/// One-time privilege setup: make /etc/dnsmasq.d writable by the current user.
/// Uses pkexec once; after this all DNS block operations work without prompts.
fn run_dns_privilege_setup() -> Result<(), String> {
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "root".to_string());

    let script = format!(
        "mkdir -p {DNSMASQ_CONF_DIR} && \
         chown {user}:{user} {DNSMASQ_CONF_DIR} && \
         chmod 755 {DNSMASQ_CONF_DIR} && \
         (systemctl enable --now dnsmasq 2>/dev/null || true)"
    );

    let status = Command::new("pkexec")
        .args(["bash", "-c", &script])
        .status()
        .map_err(|e| format!("pkexec_not_found: {e}"))?;

    if !status.success() {
        return Err("permission_denied: Administrator password required to set up DNS blocking".to_string());
    }

    // Verify it worked
    if !has_dns_write_access() {
        return Err("setup_failed: DNS blocking setup completed but directory is still not writable".to_string());
    }

    Ok(())
}

/// Write DNS block content — tries direct write first (after one-time setup),
/// falls back to pkexec only if needed.
fn write_dns_file(path: &str, content: &str) -> Result<(), String> {
    match fs::write(path, content) {
        Ok(()) => Ok(()),
        Err(_) => {
            // Fallback: pkexec cp via temp file
            let temp = std::env::temp_dir().join(format!("lsc-{}.tmp", std::process::id()));
            std::fs::write(&temp, content).map_err(|e| format!("io_error:temp: {}", e))?;
            let pkexec_status = Command::new("pkexec")
                .args(["cp", temp.to_str().unwrap_or(""), path])
                .status();
            let _ = std::fs::remove_file(temp);
            match pkexec_status {
                Ok(s) if s.success() => Ok(()),
                Ok(_) => Err("permission_denied: Administrator password required".to_string()),
                Err(e) => Err(format!("permission_denied: cannot write {} ({})", path, e)),
            }
        }
    }
}

/// Sync enabled DB entries to the active blocking file (dnsmasq config or /etc/hosts).
fn sync_dns_block_to_system(conn: &Connection) -> Result<(), String> {
    let entries = db::get_dns_block_entries(conn, None, true)
        .map_err(|e| format!("db_error:{e}"))?;

    if is_dnsmasq_available() {
        // Ensure config dir exists (try direct first, then pkexec)
        if std::fs::create_dir_all(DNSMASQ_CONF_DIR).is_err() {
            let _ = Command::new("pkexec")
                .args(["mkdir", "-p", DNSMASQ_CONF_DIR])
                .status();
        }

        let lines: Vec<String> = entries
            .iter()
            .map(|e| format!("address=/{}/0.0.0.0", e.domain))
            .collect();
        let content = lines.join("\n") + "\n";

        write_dns_file(DNSMASQ_CONF_FILE, &content)?;

        // Best-effort reload — try direct systemctl first, then pkexec, then killall
        let _ = Command::new("systemctl")
            .args(["reload", "dnsmasq"])
            .status();
        let _ = Command::new("pkexec")
            .args(["systemctl", "reload", "dnsmasq"])
            .status();
        let _ = Command::new("killall")
            .args(["-HUP", "dnsmasq"])
            .status();
    } else {
        // Fallback: rewrite /etc/hosts, preserving non-LSC lines
        let hosts_content = read_hosts().unwrap_or_default();
        let preserved: Vec<&str> = hosts_content
            .lines()
            .filter(|line| !line.contains(LSC_MARKER))
            .collect();

        let mut new_content = preserved.join("\n");
        if !new_content.ends_with('\n') {
            new_content.push('\n');
        }
        for entry in entries {
            new_content.push_str(&format!("0.0.0.0 {} {} {}\n", entry.domain, LSC_MARKER, entry.added_at));
        }
        write_dns_file(HOSTS_PATH, &new_content)?;
    }

    Ok(())
}

fn seed_default_blocklist(conn: &Connection) -> Result<(), String> {
    let categories: Vec<(&str, Vec<&str>)> = vec![
        ("ads", vec![
            "doubleclick.net", "googleadservices.com", "googlesyndication.com",
            "googleads.g.doubleclick.net", "ads.yahoo.com", "advertising.com",
            "adsystem.amazon.com", "ads.facebook.com", "ads.twitter.com",
            "ads.linkedin.com", "ads.reddit.com", "ads.tiktok.com",
            "pagead2.googlesyndication.com", "tpc.googlesyndication.com",
        ]),
        ("malware", vec![
            "malware.com", "phishing.com", "virus.com", "trojan.com",
            "botnet.com", "ransomware.com", "spyware.com", "adware.com",
        ]),
        ("tracking", vec![
            "google-analytics.com", "analytics.google.com", "hotjar.com",
            "mixpanel.com", "segment.io", "amplitude.com", "heap.io",
            "kissmetrics.com", "quantserve.com", "scorecardresearch.com",
            "facebook-traffic.com", "pixel.facebook.com", "connect.facebook.net",
        ]),
        ("social", vec![
            "pixel.instagram.com", "analytics.instagram.com",
            "ads.pinterest.com", "analytics.pinterest.com",
            "ads.snapchat.com", "sc-analytics.appspot.com",
        ]),
    ];

    let now = Utc::now().to_rfc3339();
    for (cat, domains) in categories {
        for domain in domains {
            let entry = crate::types::DnsBlockEntry {
                domain: domain.to_string(),
                category: cat.to_string(),
                source: "built-in".to_string(),
                enabled: true,
                added_at: now.clone(),
            };
            let _ = db::upsert_dns_block_entry(conn, &entry);
        }
    }
    Ok(())
}

#[tauri::command]
pub async fn get_dns_block_list(
    app: AppHandle,
    category: Option<String>,
) -> Result<Vec<DnsBlockEntry>, String> {
    tokio::task::spawn_blocking(move || {
        let state = app.state::<db::DbState>();
        let conn = state.0.lock().map_err(|e| format!("db_lock_error:{e}"))?;
        let entries = db::get_dns_block_entries(&conn, category.as_deref(), false)
            .map_err(|e| format!("db_error:{e}"))?;
        Ok(entries)
    }).await.map_err(|e| format!("join_error:{e}"))?
}

#[tauri::command]
pub async fn get_dns_block_stats(app: AppHandle) -> Result<DnsBlockStats, String> {
    tokio::task::spawn_blocking(move || {
        let state = app.state::<db::DbState>();
        let conn = state.0.lock().map_err(|e| format!("db_lock_error:{e}"))?;
        let categories = db::get_dns_block_categories(&conn)
            .map_err(|e| format!("db_error:{e}"))?;
        let total = db::get_dns_block_enabled_count(&conn)
            .map_err(|e| format!("db_error:{e}"))?;
        Ok(DnsBlockStats {
            mode: dnsmasq_mode().to_string(),
            total_blocked: total,
            categories,
            needs_setup: !has_dns_write_access(),
        })
    }).await.map_err(|e| format!("join_error:{e}"))?
}

#[tauri::command]
pub async fn check_dns_privileges() -> Result<bool, String> {
    tokio::task::spawn_blocking(|| {
        Ok(has_dns_write_access())
    }).await.map_err(|e| format!("join_error:{e}"))?
}

#[tauri::command]
pub async fn setup_dns_privileges() -> Result<DnsBlockStats, String> {
    tokio::task::spawn_blocking(|| {
        run_dns_privilege_setup()?;
        // Return fresh stats
        let categories = db::get_dns_block_categories(&Connection::open_in_memory()
            .map_err(|e| format!("db_error:{e}"))?)
            .unwrap_or_default();
        Ok(DnsBlockStats {
            mode: dnsmasq_mode().to_string(),
            total_blocked: 0,
            categories,
            needs_setup: false,
        })
    }).await.map_err(|e| format!("join_error:{e}"))?
}

#[tauri::command]
pub async fn add_dns_block_entry(
    app: AppHandle,
    domain: String,
    category: Option<String>,
) -> Result<Vec<DnsBlockEntry>, String> {
    tokio::task::spawn_blocking(move || {
        let state = app.state::<db::DbState>();
        let conn = state.0.lock().map_err(|e| format!("db_lock_error:{e}"))?;
        let entry = crate::types::DnsBlockEntry {
            domain: domain.trim().to_lowercase(),
            category: category.unwrap_or_else(|| "custom".to_string()),
            source: "manual".to_string(),
            enabled: true,
            added_at: Utc::now().to_rfc3339(),
        };
        db::upsert_dns_block_entry(&conn, &entry).map_err(|e| format!("db_error:{e}"))?;
        sync_dns_block_to_system(&conn)?;
        let entries = db::get_dns_block_entries(&conn, None, false)
            .map_err(|e| format!("db_error:{e}"))?;
        Ok(entries)
    }).await.map_err(|e| format!("join_error:{e}"))?
}

#[tauri::command]
pub async fn remove_dns_block_entry(
    app: AppHandle,
    domain: String,
) -> Result<Vec<DnsBlockEntry>, String> {
    tokio::task::spawn_blocking(move || {
        let state = app.state::<db::DbState>();
        let conn = state.0.lock().map_err(|e| format!("db_lock_error:{e}"))?;
        db::delete_dns_block_entry(&conn, &domain).map_err(|e| format!("db_error:{e}"))?;
        sync_dns_block_to_system(&conn)?;
        let entries = db::get_dns_block_entries(&conn, None, false)
            .map_err(|e| format!("db_error:{e}"))?;
        Ok(entries)
    }).await.map_err(|e| format!("join_error:{e}"))?
}

#[tauri::command]
pub async fn toggle_dns_category(
    app: AppHandle,
    category: String,
    enabled: bool,
) -> Result<DnsBlockStats, String> {
    tokio::task::spawn_blocking(move || {
        let state = app.state::<db::DbState>();
        let conn = state.0.lock().map_err(|e| format!("db_lock_error:{e}"))?;
        db::set_dns_category_enabled(&conn, &category, enabled)
            .map_err(|e| format!("db_error:{e}"))?;
        sync_dns_block_to_system(&conn)?;
        let categories = db::get_dns_block_categories(&conn)
            .map_err(|e| format!("db_error:{e}"))?;
        let total = db::get_dns_block_enabled_count(&conn)
            .map_err(|e| format!("db_error:{e}"))?;
        Ok(DnsBlockStats {
            mode: dnsmasq_mode().to_string(),
            total_blocked: total,
            categories,
            needs_setup: !has_dns_write_access(),
        })
    }).await.map_err(|e| format!("join_error:{e}"))?
}

#[tauri::command]
pub async fn import_dns_blocklist(
    app: AppHandle,
    _category: String,
) -> Result<DnsBlockStats, String> {
    tokio::task::spawn_blocking(move || {
        let state = app.state::<db::DbState>();
        let conn = state.0.lock().map_err(|e| format!("db_lock_error:{e}"))?;

        // Check if table is empty — seed defaults on first use
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM dns_block_entries", [], |r| r.get(0))
            .unwrap_or(0);
        if count == 0 {
            seed_default_blocklist(&conn)?;
        }

        sync_dns_block_to_system(&conn)?;
        let categories = db::get_dns_block_categories(&conn)
            .map_err(|e| format!("db_error:{e}"))?;
        let total = db::get_dns_block_enabled_count(&conn)
            .map_err(|e| format!("db_error:{e}"))?;
        Ok(DnsBlockStats {
            mode: dnsmasq_mode().to_string(),
            total_blocked: total,
            categories,
            needs_setup: !has_dns_write_access(),
        })
    }).await.map_err(|e| format!("join_error:{e}"))?
}

// ── Network Usage ────────────────────────────────────────────────────────────

/// Read /proc/net/dev and return a map of interface -> (bytes_sent, bytes_received, connection_type, ssid)
fn read_network_stats() -> HashMap<String, (u64, u64, String, Option<String>)> {
    let mut result = HashMap::new();
    let content = match fs::read_to_string("/proc/net/dev") {
        Ok(c) => c,
        Err(_) => return result,
    };

    for (i, line) in content.lines().enumerate() {
        if i < 2 {
            continue;
        } // skip header lines
        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        let Some((iface_part, rest)) = line.split_once(':') else { continue; };
        let iface = iface_part.trim();
        if iface == "lo" {
            continue;
        } // skip loopback

        let nums: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|s| s.parse::<u64>().ok())
            .collect();
        if nums.len() < 9 {
            continue;
        }

        let bytes_received = nums[0];
        let bytes_sent = nums[8];
        let conn_type = classify_interface(iface).to_string();
        let ssid = if conn_type == "wifi" {
            get_wifi_ssid(iface)
        } else {
            None
        };

        result.insert(iface.to_string(), (bytes_sent, bytes_received, conn_type, ssid));
    }

    result
}

/// Try to determine the Wi-Fi SSID for an interface using iw, iwconfig, or nmcli.
fn get_wifi_ssid(iface: &str) -> Option<String> {
    // Try `iw dev <iface> link`
    if let Ok(out) = Command::new("iw").args(["dev", iface, "link"]).output() {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let line = line.trim();
            if let Some(ssid) = line.strip_prefix("SSID ") {
                let ssid = ssid.trim();
                if !ssid.is_empty() {
                    return Some(ssid.to_string());
                }
            }
        }
    }

    // Try `iwconfig <iface>`
    if let Ok(out) = Command::new("iwconfig").arg(iface).output() {
        let stdout = String::from_utf8_lossy(&out.stdout);
        if let Some(start) = stdout.find("ESSID:\"") {
            let rest = &stdout[start + 7..];
            if let Some(end) = rest.find('"') {
                let ssid = &rest[..end];
                if !ssid.is_empty() && ssid != "off/any" {
                    return Some(ssid.to_string());
                }
            }
        }
    }

    // Try `nmcli -t -f GENERAL.CONNECTION device show <iface>`
    if let Ok(out) = Command::new("nmcli")
        .args(["-t", "-f", "GENERAL.CONNECTION", "device", "show", iface])
        .output()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            if let Some(val) = line.strip_prefix("GENERAL.CONNECTION:") {
                let val = val.trim();
                if !val.is_empty() && val != "--" {
                    return Some(val.to_string());
                }
            }
        }
    }

    None
}

/// Spawn a background thread that reads /proc/net/dev every 30 seconds and
/// writes interface deltas into the database.
pub fn start_network_usage_collector(app_handle: AppHandle) {
    std::thread::spawn(move || {
        let mut last_readings: HashMap<String, (u64, u64)> = HashMap::new();

        // Establish baseline without writing to DB.
        let initial = read_network_stats();
        for (iface, (sent, recv, _, _)) in &initial {
            last_readings.insert(iface.clone(), (*sent, *recv));
        }

        loop {
            std::thread::sleep(std::time::Duration::from_secs(30));
            let current = read_network_stats();
            for (iface, (sent, recv, conn_type, ssid)) in current {
                if let Some((last_sent, last_recv)) = last_readings.get(&iface) {
                    let delta_sent = sent.saturating_sub(*last_sent);
                    let delta_recv = recv.saturating_sub(*last_recv);
                    if delta_sent > 0 || delta_recv > 0 {
                        let record = crate::types::NetworkUsageRecord {
                            id: uuid::Uuid::new_v4().to_string(),
                            timestamp: chrono::Utc::now().to_rfc3339(),
                            interface_name: iface.clone(),
                            connection_type: conn_type,
                            ssid: ssid.clone(),
                            bytes_sent: delta_sent,
                            bytes_received: delta_recv,
                        };
                        let state = app_handle.state::<db::DbState>();
                        let conn = state.0.lock().map_err(|e| format!("db_lock:{e}"));
                        if let Ok(ref db_conn) = conn {
                            let _ = insert_usage_record(db_conn, &record);
                        }
                    }
                }
                last_readings.insert(iface, (sent, recv));
            }
        }
    });
}

#[tauri::command]
pub async fn get_network_usage(app: AppHandle) -> Result<NetworkUsageStats, String> {
    tokio::task::spawn_blocking(move || {
        let state = app.state::<db::DbState>();
        let conn = state.0.lock().map_err(|e| format!("db_lock_error:{e}"))?;
        let records = get_all_usage_records(&conn).map_err(|e| format!("db_error:{e}"))?;

    let (daily, daily_total_sent, daily_total_received) = aggregate_by_hour(&records);
    let (weekly, weekly_total_sent, weekly_total_received) = aggregate_by_day(&records, 7);
    let (monthly, monthly_total_sent, monthly_total_received) = aggregate_by_day(&records, 30);
    let by_connection = aggregate_by_connection(&records, 30);

    Ok(NetworkUsageStats {
        daily,
        weekly,
        monthly,
        daily_total_sent,
        daily_total_received,
        weekly_total_sent,
        weekly_total_received,
        monthly_total_sent,
        monthly_total_received,
        by_connection,
    })
    }).await.map_err(|e| format!("join_error:{e}"))?
}

#[tauri::command]
pub async fn reset_network_usage(app: AppHandle) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        let state = app.state::<db::DbState>();
        let conn = state.0.lock().map_err(|e| format!("db_lock_error:{e}"))?;
        delete_network_usage(&conn).map_err(|e| format!("db_error:{e}"))
    }).await.map_err(|e| format!("join_error:{e}"))?
}

/// Return live per-interface stats by sampling /proc/net/dev twice (1 s apart).
#[tauri::command]
pub async fn get_live_network_usage() -> Result<Vec<NetworkInterfaceStats>, String> {
    tokio::task::spawn_blocking(|| {
        let first = read_network_stats();
        std::thread::sleep(std::time::Duration::from_secs(1));
        let second = read_network_stats();

    let mut results = Vec::new();
    for (iface, (sent2, recv2, conn_type, ssid)) in second {
        if let Some((sent1, recv1, _, _)) = first.get(&iface) {
            let ds = sent2.saturating_sub(*sent1);
            let dr = recv2.saturating_sub(*recv1);
            results.push(NetworkInterfaceStats {
                interface_name: iface,
                connection_type: conn_type,
                ssid,
                bytes_sent: sent2,
                bytes_received: recv2,
                bytes_sent_per_sec: ds,
                bytes_received_per_sec: dr,
            });
        }
    }

    Ok(results)
    }).await.map_err(|e| format!("join_error:{e}"))?
}

// ── Nmap Scanning ────────────────────────────────────────────────────────────

/// Parse one line of greppable nmap output (`-oG -`).
/// Format: Host: 192.168.1.1 (hostname)   Ports: 22/open/tcp/ssh/OpenSSH 8.9p1/
fn parse_nmap_greppable(output: &str, scan_type: &str) -> Vec<NmapResult> {
    let mut results = Vec::new();
    for line in output.lines() {
        if !line.starts_with("Host:") {
            continue;
        }
        // Extract IP and hostname
        let rest = line.strip_prefix("Host: ").unwrap_or("");
        let (ip_host, ports_part) = match rest.split_once("  Ports: ") {
            Some(p) => p,
            None => continue,
        };
        let ip = ip_host.split('(').next().unwrap_or("").trim().to_string();
        let hostname = if ip_host.contains('(') {
            ip_host.split('(').nth(1).and_then(|s| s.strip_suffix(')')).unwrap_or("").to_string()
        } else {
            String::new()
        };
        if ip.is_empty() {
            continue;
        }
        let mut ports = Vec::new();
        for port_entry in ports_part.split(", ") {
            let port_entry = port_entry.trim();
            if port_entry.is_empty() {
                continue;
            }
            // Format: 22/open/tcp/ssh/OpenSSH 8.9p1/
            let segments: Vec<&str> = port_entry.split('/').collect();
            if segments.len() >= 4 {
                let port_num = segments[0].parse::<u16>().unwrap_or(0);
                let state = segments[1].to_string();
                let protocol = segments[2].to_string();
                let service = if segments.len() > 3 && !segments[3].is_empty() {
                    Some(segments[3].to_string())
                } else {
                    None
                };
                let (product, version) = if segments.len() > 4 && !segments[4].is_empty() {
                    let raw = segments[4].to_string();
                    // Try to split product + version (e.g. "OpenSSH 8.9p1")
                    let parts: Vec<&str> = raw.splitn(2, |c: char| c.is_ascii_digit()).collect();
                    if parts.len() > 1 && !parts[0].is_empty() {
                        (Some(parts[0].trim().to_string()), Some(raw.clone()))
                    } else {
                        (None, Some(raw))
                    }
                } else {
                    (None, None)
                };
                ports.push(NmapPort {
                    port: port_num,
                    protocol,
                    state,
                    service,
                    product,
                    version,
                });
            }
        }
        results.push(NmapResult {
            ip,
            hostname,
            ports,
            scan_type: scan_type.to_string(),
        });
    }
    results
}

/// Run `nmap -sV <ip>` to detect running services and their versions.
#[tauri::command]
pub async fn nmap_scan_services(ip: String) -> Result<Vec<NmapResult>, String> {
    tokio::task::spawn_blocking(move || {
        let out = Command::new("nmap")
            .args(["-sV", "--max-retries", "2", "--host-timeout", "60s", "-oG", "-", &ip])
            .output()
            .map_err(|e| format!("tool_unavailable:nmap ({})", e))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!("nmap_error:{}", stderr));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        Ok(parse_nmap_greppable(&stdout, "service"))
    }).await.map_err(|e| format!("join_error:{e}"))?
}

/// Run `nmap -p- <ip>` to scan all 65535 ports (or `nmap <ip>` for top ports).
#[tauri::command]
pub async fn nmap_scan_ports(ip: String) -> Result<Vec<NmapResult>, String> {
    tokio::task::spawn_blocking(move || {
        let out = Command::new("nmap")
            .args(["--max-retries", "2", "--host-timeout", "120s", "-oG", "-", &ip])
            .output()
            .map_err(|e| format!("tool_unavailable:nmap ({})", e))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!("nmap_error:{}", stderr));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        Ok(parse_nmap_greppable(&stdout, "port"))
    }).await.map_err(|e| format!("join_error:{e}"))?
}