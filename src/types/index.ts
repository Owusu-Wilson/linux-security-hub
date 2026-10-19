export type ShieldState = 'green' | 'orange' | 'red';
export type Severity = 'High' | 'Medium' | 'Info';

export interface DashboardStatus {
  securityScore: number;        // 0–100
  firewallEnabled: boolean;
  firewallStatusKnown: boolean;
  vpnConnected: boolean;
  activeDeviceCount: number;
  highAlertCount: number;
}

export interface DriveInfo {
  mountPoint: string;
  totalBytes: number;
  usedBytes: number;
  availableBytes: number;
  usagePercent: number;
}

export interface SystemInfo {
  hostname: string;
  ramTotalBytes: number;
  ramUsedBytes: number;
  drives: DriveInfo[];
}

export interface NetworkInfo {
  interfaceName: string;       // e.g. "wlan0", "eth0"
  connectionType: 'wifi' | 'ethernet' | 'other';
  networkName: string;         // SSID for wifi, interface name for ethernet
  ipAddress: string;
}

export interface NetworkDevice {
  ip: string;
  hostname: string;
  macAddress?: string;
  vendor?: string;      // 👈 new
  deviceType?: string;  // 👈 new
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
  category: string;
  source: string;
  enabled: boolean;
  addedAt: string; // ISO timestamp
}

export interface DnsBlockCategory {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  count: number;
}

export interface DnsBlockStats {
  mode: 'dnsmasq' | 'hosts' | 'none';
  totalBlocked: number;
  categories: DnsBlockCategory[];
  needsSetup: boolean;
  unavailableReason?: string | null;
}

// ── Privileged backend readiness ─────────────────────────────────────────────

export type BackendState =
  | 'ready'
  | 'degraded'
  | 'service_unavailable'
  | 'unauthorized'
  | 'version_mismatch';

export interface BackendReadiness {
  state: BackendState;
  message: string;
  protocolVersion?: number | null;
  daemonVersion?: string | null;
  missingTools: string[];
  persistentAccess: boolean;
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

export interface NetworkUsageRecord {
  id: string;
  timestamp: string;
  interfaceName: string;
  connectionType: string;
  ssid?: string;
  bytesSent: number;
  bytesReceived: number;
}

export interface NetworkUsageAggregated {
  label: string;
  bytesSent: number;
  bytesReceived: number;
}

export interface ConnectionUsageSummary {
  connectionType: string;
  ssid?: string;
  totalSent: number;
  totalReceived: number;
}

export interface NetworkUsageStats {
  daily: NetworkUsageAggregated[];
  weekly: NetworkUsageAggregated[];
  monthly: NetworkUsageAggregated[];
  dailyTotalSent: number;
  dailyTotalReceived: number;
  weeklyTotalSent: number;
  weeklyTotalReceived: number;
  monthlyTotalSent: number;
  monthlyTotalReceived: number;
  byConnection: ConnectionUsageSummary[];
}

export interface NetworkInterfaceStats {
  interfaceName: string;
  connectionType: string;
  ssid?: string;
  bytesSent: number;
  bytesReceived: number;
  bytesSentPerSec: number;
  bytesReceivedPerSec: number;
}

// ── Nmap ─────────────────────────────────────────────────────────────────────

export interface NmapPort {
  port: number;
  protocol: string;
  state: string;
  service?: string;
  product?: string;
  version?: string;
}

export interface NmapResult {
  ip: string;
  hostname: string;
  ports: NmapPort[];
  scanType: string;
}

// ── Onboarding / Dependencies ────────────────────────────────────────────────

export interface DependencyInfo {
  binary: string;
  packageName: string;
  category: string;
  description: string;
  installed: boolean;
}

// ── WireGuard ────────────────────────────────────────────────────────────────

export interface WireguardKeyPair {
  privateKey: string;
  publicKey: string;
}

export interface WireguardConfigInput {
  privateKey: string;
  localIpAddress: string;
  dnsServer?: string;
  peerPublicKey: string;
  peerEndpoint: string;
  allowedIps?: string;
}

export interface WireguardTelemetry {
  interfaceName: string;
  endpointIp?: string;
  latestHandshake?: string;
  bytesReceived: number;
  bytesSent: number;
}
