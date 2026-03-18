# Design Document: Linux Security Center

## Overview

Linux Security Center is a Tauri v2 desktop application that wraps native Linux CLI utilities in a modern React/TypeScript UI. The Rust backend executes system commands (via `std::process::Command`), parses their output, and exposes typed Tauri commands to the frontend. The frontend is a single-page React app using React Router for navigation, Zustand for global state, and Tailwind CSS for styling.

The application window is sized at 1280×800 minimum. All system data is fetched on-demand when a page is navigated to, with periodic polling (every 30 seconds) for dashboard status. Real-time events (VPN state changes, new alerts) are pushed from the backend using Tauri's event system.

---

## Architecture

```mermaid
graph TD
    subgraph Frontend ["Frontend (React/TypeScript)"]
        Router["React Router"]
        Pages["Page Components"]
        Store["Zustand Store"]
        StatusBar["Status Bar"]
    end

    subgraph Tauri ["Tauri Bridge"]
        Commands["Tauri Commands (invoke)"]
        Events["Tauri Events (listen)"]
    end

    subgraph Backend ["Backend (Rust)"]
        Modules["Module Handlers\n(network, file, users,\nservices, vpn, alerts, logs)"]
        DB["SQLite (rusqlite)\nalerts + logs"]
        SysCmd["std::process::Command\n(shell utilities)"]
    end

    Pages --> Commands
    Commands --> Modules
    Modules --> SysCmd
    Modules --> DB
    Backend --> Events
    Events --> Store
    Store --> Pages
    Store --> StatusBar
```

The backend is organized into Rust modules, one per security domain. Each module exposes one or more `#[tauri::command]` functions registered in `lib.rs`. The frontend calls these via `invoke()` from `@tauri-apps/api/core`.

---

## Components and Interfaces

### Frontend Components

```
src/
  components/
    Shell.tsx           # App shell: sidebar + content area + status bar
    Sidebar.tsx         # Navigation sidebar (collapsible)
    StatusBar.tsx       # Bottom status bar
    ShieldIndicator.tsx # Animated shield with color state
    ModuleCard.tsx      # Clickable domain card
    AlertBadge.tsx      # Unacknowledged alert count badge
  pages/
    Dashboard.tsx
    NetworkSecurity.tsx
    FileSecurity.tsx
    UsersPermissions.tsx
    ServicesMonitoring.tsx
    VpnManagement.tsx
    AlertsPage.tsx
    LogsPage.tsx
  store/
    useSecurityStore.ts # Zustand store for global status
  hooks/
    useBackend.ts       # Typed wrappers around invoke()
    usePolling.ts       # Generic polling hook
  types/
    index.ts            # All shared TypeScript types
```

### Tauri Command Interface

All commands follow the pattern: success returns `Ok(T)`, failure returns `Err(String)` mapped to a JS-thrown error.

```typescript
// Dashboard
invoke<DashboardStatus>('get_dashboard_status')

// Network
invoke<NetworkDevice[]>('get_network_devices')
invoke<ActiveConnection[]>('get_active_connections')
invoke<OpenPort[]>('get_open_ports')
invoke<FirewallStatus>('toggle_firewall', { enable: boolean })
invoke<DnsBlockEntry[]>('get_dns_block_list')
invoke<DnsBlockEntry[]>('add_dns_block_entry', { domain: string })
invoke<DnsBlockEntry[]>('remove_dns_block_entry', { domain: string })

// File Security
invoke<void>('start_file_scan', { path: string })  // emits scan_progress events
invoke<ScanResult>('get_last_scan_result')
invoke<QuarantineEntry[]>('get_quarantine_list')
invoke<void>('quarantine_file', { filePath: string })
invoke<void>('restore_quarantine', { entryId: string })
invoke<void>('delete_quarantine', { entryId: string })
invoke<void>('set_integrity_baseline', { directory: string })
invoke<IntegrityCheckResult>('run_integrity_check', { directory: string })

// Users
invoke<SystemUser[]>('get_system_users')
invoke<PermissionRisk[]>('run_permission_audit')

// Services
invoke<ServiceInfo[]>('get_services')
invoke<ProcessInfo[]>('get_processes')
invoke<void>('set_service_startup', { name: string, enable: boolean })

// VPN
invoke<VpnProfile[]>('get_vpn_profiles')
invoke<VpnProfile>('connect_vpn', { name: string })
invoke<VpnProfile>('disconnect_vpn', { name: string })
invoke<void>('set_kill_switch', { enable: boolean })
invoke<void>('set_vpn_autoconnect', { name: string, enable: boolean })

// Alerts
invoke<Alert[]>('get_alerts', { page: number })
invoke<void>('acknowledge_alert', { id: string })

// Logs
invoke<LogRecord[]>('get_logs', { page: number, module?: string, from?: string, to?: string, keyword?: string })
invoke<string>('export_logs', { path: string, filters: LogFilters })
```

---

## Data Models

### TypeScript Types (`src/types/index.ts`)

```typescript
export type ShieldState = 'green' | 'orange' | 'red';
export type Severity = 'High' | 'Medium' | 'Info';

export interface DashboardStatus {
  securityScore: number;        // 0–100
  firewallEnabled: boolean;
  vpnConnected: boolean;
  activeDeviceCount: number;
  highAlertCount: number;
}

export interface NetworkDevice {
  ip: string;
  hostname: string;
  macAddress?: string;
}

export interface ActiveConnection {
  protocol: string;
  localAddress: string;
  remoteAddress: string;
  state: string;
  processName: string;
}

export interface OpenPort {
  port: number;
  protocol: string;
  processName: string;
}

export interface FirewallStatus {
  enabled: boolean;
}

export interface DnsBlockEntry {
  domain: string;
  addedAt: string; // ISO timestamp
}

export interface ScanProgress {
  scannedFiles: number;
  currentFile: string;
}

export interface ThreatEntry {
  filePath: string;
  threatName: string;
}

export interface ScanResult {
  scannedCount: number;
  threatCount: number;
  threats: ThreatEntry[];
  completedAt: string;
}

export interface QuarantineEntry {
  id: string;
  originalPath: string;
  quarantinedAt: string;
  threatName?: string;
}

export interface IntegrityCheckResult {
  directory: string;
  addedFiles: string[];
  modifiedFiles: string[];
  deletedFiles: string[];
  checkedAt: string;
}

export interface SystemUser {
  username: string;
  uid: number;
  gid: number;
  homeDir: string;
  shell: string;
  isAdmin: boolean;
  inactive: boolean;
  lastLogin?: string;
}

export interface PermissionRisk {
  path: string;
  permissions: string;
  riskType: 'world-writable' | 'suid' | 'sgid';
}

export interface ServiceInfo {
  name: string;
  description: string;
  loadState: string;
  activeState: string;
  subState: string;
  enabledAtStartup: boolean;
}

export interface ProcessInfo {
  pid: number;
  name: string;
  cpuPercent: number;
  memoryRss: number;   // bytes
  cmdline: string;
  suspicious: boolean;
}

export interface VpnProfile {
  name: string;
  type: string;
  state: 'connected' | 'disconnected' | 'connecting';
  autoConnect: boolean;
}

export interface Alert {
  id: string;
  severity: Severity;
  sourceModule: string;
  description: string;
  timestamp: string;
  acknowledged: boolean;
}

export interface LogRecord {
  id: string;
  severity: Severity;
  sourceModule: string;
  description: string;
  timestamp: string;
}

export interface LogFilters {
  module?: string;
  from?: string;
  to?: string;
  keyword?: string;
}
```

### Rust Data Structures (`src-tauri/src/`)

Each module defines `serde::Serialize` / `serde::Deserialize` structs mirroring the TypeScript types above. The SQLite schema for alerts/logs:

```sql
CREATE TABLE IF NOT EXISTS alerts (
  id          TEXT PRIMARY KEY,
  severity    TEXT NOT NULL,
  source      TEXT NOT NULL,
  description TEXT NOT NULL,
  timestamp   TEXT NOT NULL,
  acknowledged INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS log_events (
  id          TEXT PRIMARY KEY,
  severity    TEXT NOT NULL,
  source      TEXT NOT NULL,
  description TEXT NOT NULL,
  timestamp   TEXT NOT NULL
);
```

The quarantine manifest is stored as JSON at `~/.local/share/linux-security-center/quarantine/manifest.json`.

The integrity baselines are stored as JSON files at `~/.local/share/linux-security-center/baselines/<directory-hash>.json`.

---

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

---

### Property 1: Security score is always bounded

*For any* combination of boolean security inputs (firewall enabled, VPN connected, no high alerts, no world-writable files, no suspicious services), the computed Security_Score must be an integer in the range [0, 100] inclusive.

**Validates: Requirements 1.2**

---

### Property 2: Shield state matches score threshold

*For any* Security_Score value, the Shield_Indicator state must be exactly: `green` when score ≥ 80, `orange` when 50 ≤ score ≤ 79, and `red` when score < 50. No score value may produce an undefined or incorrect state.

**Validates: Requirements 1.3, 1.4, 1.5**

---

### Property 3: Dashboard status contains all required fields

*For any* system state, the DashboardStatus returned by `get_dashboard_status` must contain non-null values for all four fields: `firewallEnabled`, `vpnConnected`, `activeDeviceCount`, and `highAlertCount`.

**Validates: Requirements 1.6**

---

### Property 4: ARP/IP neighbor output parser correctness

*For any* valid `arp -a` or `ip neigh` output string, the parser must return a list of NetworkDevice records where every record has a non-empty `ip` field, and the total count of records equals the number of valid address lines in the input.

**Validates: Requirements 2.1**

---

### Property 5: Active connections parser correctness

*For any* valid `ss -tunap` output string, the parser must return a list of ActiveConnection records where every record has non-empty `protocol`, `localAddress`, and `state` fields.

**Validates: Requirements 2.2**

---

### Property 6: Open ports parser correctness

*For any* valid `ss -tlnp` output string, the parser must return a list of OpenPort records where every record has a `port` value in the range [1, 65535].

**Validates: Requirements 2.3**

---

### Property 7: DNS block list round-trip

*For any* domain string, adding it to the DNS block list and then removing it must result in the block list being identical to its state before the add operation.

**Validates: Requirements 2.5, 2.6, 2.7**

---

### Property 8: Clamscan output parser correctness

*For any* valid `clamscan` output string, the parser must return a ScanResult where `threatCount` equals the length of the `threats` array, and `scannedCount` is a non-negative integer.

**Validates: Requirements 3.1, 3.2**

---

### Property 9: Quarantine round-trip

*For any* file path, quarantining a file and then restoring it must result in: the file existing at its original path, the file no longer existing in the Quarantine_Store, and the quarantine manifest containing no entry for that file.

**Validates: Requirements 3.3, 3.4**

---

### Property 10: Quarantine delete removes manifest entry

*For any* quarantine entry, deleting it must result in the quarantine manifest containing no entry with that entry's ID.

**Validates: Requirements 3.5**

---

### Property 11: Integrity baseline round-trip (no changes)

*For any* directory, setting an Integrity_Baseline and immediately running an integrity check (with no file changes in between) must return an IntegrityCheckResult with empty `addedFiles`, `modifiedFiles`, and `deletedFiles` lists.

**Validates: Requirements 3.6, 3.7**

---

### Property 12: Integrity check detects modifications

*For any* directory with an established baseline, modifying any file in that directory and then running an integrity check must result in that file appearing in the `modifiedFiles` list of the IntegrityCheckResult.

**Validates: Requirements 3.7**

---

### Property 13: /etc/passwd parser correctness

*For any* valid `/etc/passwd` file content string, the parser must return a list of SystemUser records where every record has a non-empty `username`, a non-negative `uid`, and a non-empty `shell` field.

**Validates: Requirements 4.1**

---

### Property 14: Inactive user detection correctness

*For any* `lastlog` output string, a user whose last login timestamp is more than 90 days before the current time must have `inactive = true` in the returned SystemUser record.

**Validates: Requirements 4.2**

---

### Property 15: Permission audit parser correctness

*For any* valid `find` output string for world-writable or SUID/SGID files, the parser must return a list of PermissionRisk records where every record has a non-empty `path` and a `riskType` of either `world-writable`, `suid`, or `sgid`.

**Validates: Requirements 4.3, 4.4**

---

### Property 16: Sudoers parser correctness

*For any* valid `/etc/sudoers` content string, the parser must return a list of privilege entries where every entry has a non-empty `username` or `groupname` field.

**Validates: Requirements 4.5**

---

### Property 17: Systemctl JSON parser correctness

*For any* valid `systemctl list-units --output=json` output string, the parser must return a list of ServiceInfo records where every record has non-empty `name`, `loadState`, and `activeState` fields.

**Validates: Requirements 5.1, 5.2**

---

### Property 18: /proc process parser correctness

*For any* valid `/proc/<pid>/status` content string, the parser must return a ProcessInfo record with a positive `pid`, non-empty `name`, and non-negative `memoryRss`.

**Validates: Requirements 5.4**

---

### Property 19: Suspicious flag correctness

*For any* ProcessInfo record, if `cpuPercent > 80` or `memoryRss > 524288000` (500 MB), then `suspicious` must be `true`; otherwise `suspicious` must be `false`.

**Validates: Requirements 5.5, 5.6**

---

### Property 20: nmcli output parser correctness

*For any* valid `nmcli connection show` output string, the parser must return a list of VpnProfile records where every record has a non-empty `name` and a `state` value of `connected`, `disconnected`, or `connecting`.

**Validates: Requirements 6.1**

---

### Property 21: Kill switch state round-trip

*For any* initial kill switch state, enabling and then disabling the kill switch must restore the system to its original routing state (no VPN-only ufw rules present).

**Validates: Requirements 6.4, 6.5**

---

### Property 22: Auto-connect unit file correctness

*For any* VPN profile name, the generated systemd unit file must contain an `ExecStart` line that includes `nmcli connection up` followed by the profile name.

**Validates: Requirements 6.6**

---

### Property 23: Alert severity mapping correctness

*For any* trigger event input, the generated Alert's `severity` must match the defined mapping: High for world-writable system files / new SUID binaries / kill switch + VPN disconnected; Medium for unknown services / suspicious processes / scan threats; Info for VPN/firewall state changes / user logins.

**Validates: Requirements 7.1, 7.2, 7.3**

---

### Property 24: Alert persistence round-trip

*For any* Alert object, persisting it to the SQLite database and then querying by its ID must return an Alert with identical `severity`, `sourceModule`, `description`, and `timestamp` fields.

**Validates: Requirements 7.4**

---

### Property 25: Alert grouping and ordering correctness

*For any* list of Alert objects, the grouped display must order groups as High → Medium → Info, and within each group, alerts must be sorted in descending order by `timestamp`.

**Validates: Requirements 7.5**

---

### Property 26: Alert acknowledgement correctness

*For any* Alert ID, acknowledging the alert and then querying it must return an Alert with `acknowledged = true`.

**Validates: Requirements 7.6**

---

### Property 27: Unacknowledged High alert badge count

*For any* list of Alert objects, the badge count displayed on the Alerts navigation item must equal exactly the number of alerts with `severity = High` and `acknowledged = false`.

**Validates: Requirements 7.7**

---

### Property 28: Log pagination correctness

*For any* log database with N records and page size 50, requesting page k must return exactly `min(50, N - (k-1)*50)` records, and the records must be the correct slice of the full ordered result set.

**Validates: Requirements 8.1**

---

### Property 29: Log filter correctness

*For any* combination of active filters (module, date range, keyword), every record in the returned result set must satisfy all active filter predicates simultaneously.

**Validates: Requirements 8.2, 8.3, 8.4**

---

### Property 30: Automatic event logging completeness

*For any* quarantine action, VPN state change, firewall state change, service enable/disable, or integrity check result, after the action completes, the log database must contain at least one new record with the correct `sourceModule` for that action.

**Validates: Requirements 8.5**

---

### Property 31: Log export round-trip

*For any* set of log filters, exporting logs to CSV and then parsing the CSV must return a list of records that is identical (in content and order) to the result of querying the database with the same filters.

**Validates: Requirements 8.6**

---

### Property 32: Sidebar collapse at narrow width

*For any* window width below 900px, the sidebar must be in icon-only (collapsed) mode; for any width ≥ 900px, the sidebar must be in expanded mode.

**Validates: Requirements 9.3**

---

## Error Handling

### Backend Error Strategy

All Tauri commands return `Result<T, String>`. Errors are categorized:

- **Tool unavailable** (`ufw`, `clamscan`, `nmcli` not found): return `Err("tool_unavailable:<tool_name>")` — frontend shows a dismissible banner.
- **Permission denied** (reading `/etc/sudoers`, executing `systemctl` for privileged ops): return `Err("permission_denied:<detail>")` — frontend shows a partial result with an error badge.
- **Parse error** (unexpected command output format): return `Err("parse_error:<detail>")` — frontend shows a "data unavailable" state for that section.
- **IO error** (file not found, disk full): return `Err("io_error:<detail>")` — frontend shows an error toast.

### Frontend Error Handling

Each `invoke()` call is wrapped in a try/catch. Errors are parsed by prefix and routed to the appropriate UI treatment (banner, badge, toast, or empty state). The global Zustand store holds an `errors` map keyed by module name so errors are visible without blocking navigation.

---

## Testing Strategy

### Dual Testing Approach

Both unit tests and property-based tests are required. They are complementary:

- **Unit tests** cover specific examples, integration points, and edge cases (missing tools, permission errors, empty inputs).
- **Property-based tests** verify universal correctness across all valid inputs using randomized generation.

### Backend Testing (Rust)

- **Framework**: `proptest` crate for property-based tests; standard `#[test]` for unit tests.
- **Property tests**: Each correctness property (1–31) is implemented as a `proptest!` macro block with a minimum of 100 iterations.
- **Unit tests**: Cover error paths (tool unavailable, permission denied, malformed input), specific known-good command outputs, and SQLite CRUD operations.
- **Tag format**: Each property test is annotated with a comment: `// Feature: linux-security-center, Property N: <property_text>`

### Frontend Testing (TypeScript)

- **Framework**: Vitest + React Testing Library for unit/component tests; `fast-check` for property-based tests.
- **Property tests**: Properties 2, 25, 27, 28, 29, 32 are implemented as `fast-check` arbitraries.
- **Component tests**: Properties 1, 7, 8 (dashboard render, navigation, status bar) are implemented as React Testing Library examples.
- **Tag format**: `// Feature: linux-security-center, Property N: <property_text>`
- **Minimum iterations**: 100 per property test (`fc.assert(fc.property(...), { numRuns: 100 })`).

### Test Organization

```
src-tauri/src/
  network/mod.rs + tests.rs
  file_security/mod.rs + tests.rs
  users/mod.rs + tests.rs
  services/mod.rs + tests.rs
  vpn/mod.rs + tests.rs
  alerts/mod.rs + tests.rs
  logs/mod.rs + tests.rs

src/
  __tests__/
    dashboard.test.tsx
    alerts.test.tsx
    logs.test.tsx
    shell.test.tsx
```
