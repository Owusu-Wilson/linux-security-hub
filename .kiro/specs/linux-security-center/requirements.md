# Requirements Document

## Introduction

Linux Security Center is a unified desktop security monitoring application built with Tauri v2 (Rust backend) and React/TypeScript frontend. It provides Linux desktop users with a centralized dashboard that aggregates data from native Linux system utilities — replacing the need to manually run scattered CLI tools. The application covers five security domains: network security, file protection, user and permission management, service and process monitoring, and VPN connectivity.

## Glossary

- **App**: The Linux Security Center Tauri desktop application
- **Backend**: The Rust/Tauri layer that executes system commands and exposes Tauri commands to the frontend
- **Frontend**: The React/TypeScript UI layer
- **Security_Score**: A computed integer (0–100) representing the overall security posture of the system
- **Shield_Indicator**: The large visual element on the dashboard showing green/orange/red state
- **Module_Card**: A clickable UI card representing one of the five security domains
- **Quarantine_Store**: A managed directory (e.g., `~/.local/share/linux-security-center/quarantine`) where isolated files are moved
- **Integrity_Baseline**: A stored snapshot of file hashes used to detect unauthorized changes
- **Kill_Switch**: A network rule that blocks all non-VPN traffic when the VPN connection drops
- **Alert**: A structured security event with severity (High, Medium, Info), timestamp, source module, and description
- **Service**: A systemd unit visible via `systemctl`
- **Connection**: An active network socket entry visible via `ss` or `/proc/net`

## Requirements

### Requirement 1: Security Dashboard

**User Story:** As a Linux desktop user, I want a unified security dashboard, so that I can see my overall security posture at a glance without running multiple CLI tools.

#### Acceptance Criteria

1. WHEN the App starts, THE Frontend SHALL display the dashboard as the default view with a Shield_Indicator, Security_Score, and one Module_Card per security domain.
2. THE Backend SHALL compute the Security_Score as an integer between 0 and 100 based on the weighted status of all active security checks (firewall enabled, no high-severity alerts, VPN connected, no world-writable system files, no suspicious services).
3. WHEN the Security_Score is 80 or above, THE Shield_Indicator SHALL display in green state.
4. WHEN the Security_Score is between 50 and 79 inclusive, THE Shield_Indicator SHALL display in orange state.
5. WHEN the Security_Score is below 50, THE Shield_Indicator SHALL display in red state.
6. WHEN the dashboard is loaded, THE Backend SHALL return the current status of: firewall (enabled/disabled), VPN (connected/disconnected), active device count, and open high-severity alert count.
7. WHEN a Module_Card is clicked, THE Frontend SHALL navigate to the corresponding security domain page.
8. THE Frontend SHALL display a bottom status bar showing firewall status, VPN status, active device count, and threat count on every page.

---

### Requirement 2: Network Security

**User Story:** As a Linux desktop user, I want to monitor my network activity and control network security settings, so that I can detect unauthorized connections and block threats.

#### Acceptance Criteria

1. WHEN the Network Security page is loaded, THE Backend SHALL execute `arp -a` and `ip neigh` to return a list of connected devices, each with IP address and hostname.
2. WHEN the Network Security page is loaded, THE Backend SHALL execute `ss -tunap` to return a list of active connections, each with protocol, local address, remote address, state, and associated process name.
3. WHEN the Network Security page is loaded, THE Backend SHALL execute `ss -tlnp` to return a list of open listening ports, each with port number, protocol, and associated process name.
4. WHEN a user toggles the firewall control, THE Backend SHALL execute the appropriate `ufw enable` or `ufw disable` command and return the updated firewall status.
5. WHEN the Network Security page is loaded, THE Backend SHALL read `/etc/hosts` and return the current list of DNS block entries managed by the App.
6. WHEN a user adds a domain to the DNS block list, THE Backend SHALL append a `0.0.0.0 <domain>` entry to `/etc/hosts` and return the updated block list.
7. WHEN a user removes a domain from the DNS block list, THE Backend SHALL remove the corresponding entry from `/etc/hosts` and return the updated block list.
8. IF the `ufw` command is not available on the system, THEN THE Backend SHALL return an error indicating firewall management is unavailable.

---

### Requirement 3: File Security

**User Story:** As a Linux desktop user, I want to scan files for threats and monitor important directories for unauthorized changes, so that I can protect my system from malware and tampering.

#### Acceptance Criteria

1. WHEN a user initiates a file scan on a path, THE Backend SHALL execute `clamscan --recursive` on the specified path and stream progress updates to the Frontend until the scan completes.
2. WHEN a scan completes, THE Backend SHALL return a structured result containing: scanned file count, threat count, and a list of detected threats each with file path and threat name.
3. WHEN a user quarantines a file, THE Backend SHALL move the file to the Quarantine_Store, set its permissions to `000`, and record the original path and quarantine timestamp in a JSON manifest.
4. WHEN a user restores a quarantined file, THE Backend SHALL move the file back to its original path, restore its original permissions, and remove it from the quarantine manifest.
5. WHEN a user deletes a quarantined file, THE Backend SHALL permanently delete the file from the Quarantine_Store and remove it from the quarantine manifest.
6. WHEN a user sets up integrity monitoring on a directory, THE Backend SHALL compute SHA-256 hashes of all files in the directory and store them as the Integrity_Baseline.
7. WHEN a user runs an integrity check on a monitored directory, THE Backend SHALL recompute SHA-256 hashes and compare them against the Integrity_Baseline, returning a list of added, modified, and deleted files.
8. IF `clamscan` is not available on the system, THEN THE Backend SHALL return an error indicating antivirus scanning is unavailable.

---

### Requirement 4: User and Permission Management

**User Story:** As a Linux desktop user, I want to audit system users and file permissions, so that I can identify privilege escalation risks and misconfigurations.

#### Acceptance Criteria

1. WHEN the Users page is loaded, THE Backend SHALL parse `/etc/passwd` and `/etc/group` to return a list of all system users, each with username, UID, GID, home directory, shell, and whether the user is an administrator (member of `sudo` or `wheel` group).
2. WHEN the Users page is loaded, THE Backend SHALL identify users with a last login older than 90 days by parsing the output of `lastlog` and include an `inactive` flag in the user record.
3. WHEN the permission audit is triggered, THE Backend SHALL execute `find / -xdev -perm -0002 -not -type l` to return a list of world-writable files and directories, each with path and current permissions.
4. WHEN the permission audit is triggered, THE Backend SHALL execute `find / -xdev \( -perm -4000 -o -perm -2000 \)` to return a list of SUID/SGID files, each with path and permissions.
5. WHEN the Users page is loaded, THE Backend SHALL parse `/etc/sudoers` and `/etc/sudoers.d/` to return a list of users and groups with sudo privileges.
6. IF the current process does not have permission to read `/etc/sudoers`, THEN THE Backend SHALL return a partial result with an error flag indicating elevated privileges are required for full audit.

---

### Requirement 5: Service and Process Monitoring

**User Story:** As a Linux desktop user, I want to view and manage running services and processes, so that I can identify suspicious activity and control what runs on startup.

#### Acceptance Criteria

1. WHEN the Services page is loaded, THE Backend SHALL execute `systemctl list-units --type=service --all --output=json` to return a list of all services, each with name, description, load state, active state, and sub-state.
2. WHEN the Services page is loaded, THE Backend SHALL execute `systemctl list-unit-files --type=service --output=json` to return a list of startup-enabled services.
3. WHEN a user enables or disables a service at startup, THE Backend SHALL execute `systemctl enable` or `systemctl disable` for the specified service and return the updated enabled state.
4. WHEN the Services page is loaded, THE Backend SHALL read `/proc/<pid>/status` and `/proc/<pid>/cmdline` for all running processes to return a list with PID, name, CPU usage, memory usage (RSS), and command line.
5. WHEN a process exceeds 80% CPU usage, THE Backend SHALL include a `suspicious` flag on that process record.
6. WHEN a process exceeds 500 MB RSS memory usage, THE Backend SHALL include a `suspicious` flag on that process record.
7. IF a `systemctl` command fails due to insufficient permissions, THEN THE Backend SHALL return an error indicating the operation requires elevated privileges.

---

### Requirement 6: VPN Management

**User Story:** As a Linux desktop user, I want to manage VPN connections from within the App, so that I can protect my network traffic without using the command line.

#### Acceptance Criteria

1. WHEN the VPN page is loaded, THE Backend SHALL execute `nmcli connection show` to return a list of available VPN connections, each with name, type, and current state.
2. WHEN a user connects to a VPN, THE Backend SHALL execute `nmcli connection up <name>` and return the updated connection state.
3. WHEN a user disconnects from a VPN, THE Backend SHALL execute `nmcli connection down <name>` and return the updated connection state.
4. WHEN the kill switch is enabled, THE Backend SHALL add `ufw` rules to block all traffic except through the active VPN interface, and persist the kill switch state.
5. WHEN the kill switch is disabled, THE Backend SHALL remove the VPN-only `ufw` rules and restore normal traffic routing.
6. WHEN auto-connect is enabled for a VPN profile, THE Backend SHALL write a systemd user service unit that executes `nmcli connection up <name>` at login and return the updated auto-connect state.
7. WHEN the VPN connection state changes (connected or disconnected), THE Backend SHALL emit a real-time event to the Frontend within 2 seconds of the state change.
8. IF `nmcli` is not available on the system, THEN THE Backend SHALL return an error indicating VPN management is unavailable.

---

### Requirement 7: Alerts and Notifications

**User Story:** As a Linux desktop user, I want real-time security alerts categorized by severity, so that I can quickly identify and respond to threats.

#### Acceptance Criteria

1. THE Backend SHALL generate an Alert with severity High when: a new world-writable file is detected in a system directory, a new SUID binary is detected outside of `/usr/bin` and `/usr/sbin`, or a VPN kill switch is active but VPN is disconnected.
2. THE Backend SHALL generate an Alert with severity Medium when: a new unknown service becomes active, a process exceeds the suspicious thresholds defined in Requirement 5, or a file scan detects a threat.
3. THE Backend SHALL generate an Alert with severity Info when: a VPN connection state changes, a firewall state changes, or a user login is detected via `last`.
4. WHEN an Alert is generated, THE Backend SHALL persist it to a local SQLite database with: id, severity, source module, description, timestamp, and acknowledged state.
5. WHEN the Alerts page is loaded, THE Frontend SHALL display alerts grouped by severity (High, Medium, Info) in descending timestamp order.
6. WHEN a user acknowledges an Alert, THE Backend SHALL update the acknowledged state in the database and THE Frontend SHALL move the alert to an acknowledged section.
7. WHEN an unacknowledged High-severity Alert exists, THE Frontend SHALL display a badge count on the Alerts navigation item.

---

### Requirement 8: Security Logs and Activity History

**User Story:** As a Linux desktop user, I want a searchable log of all security events, so that I can audit past activity and investigate incidents.

#### Acceptance Criteria

1. WHEN the Logs page is loaded, THE Backend SHALL query the SQLite database and return all persisted Alerts and security events, paginated at 50 records per page.
2. WHEN a user filters logs by source module, THE Backend SHALL return only records matching the specified module.
3. WHEN a user filters logs by date range, THE Backend SHALL return only records with timestamps within the specified range.
4. WHEN a user searches logs by keyword, THE Backend SHALL return records whose description contains the keyword (case-insensitive).
5. THE Backend SHALL log the following events to the database automatically: file quarantine actions, VPN state changes, firewall state changes, service enable/disable actions, and integrity check results.
6. WHEN a user exports logs, THE Backend SHALL write the filtered log records to a CSV file at a user-specified path and return the file path.

---

### Requirement 9: Application Shell and Navigation

**User Story:** As a Linux desktop user, I want a consistent application shell with sidebar navigation, so that I can move between security modules efficiently.

#### Acceptance Criteria

1. THE Frontend SHALL render a persistent left sidebar containing navigation items for: Dashboard, Network, File Security, Users, Services, VPN, Alerts, and Logs.
2. THE Frontend SHALL apply a dark theme by default using CSS custom properties, with green (#22c55e), orange (#f97316), and red (#ef4444) as semantic status colors.
3. WHEN the App window is resized below 900px width, THE Frontend SHALL collapse the sidebar to icon-only mode.
4. THE Frontend SHALL display a bottom status bar on every page showing: firewall status indicator, VPN status indicator, active device count, and unacknowledged threat count.
5. WHEN navigating between pages, THE Frontend SHALL preserve the scroll position of the sidebar and status bar.
