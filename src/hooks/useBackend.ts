import { invoke } from '@tauri-apps/api/core';
import type {
  DashboardStatus,
  SystemInfo,
  NetworkDevice,
  NetworkInfo,
  ActiveConnection,
  OpenPort,
  FirewallStatus,
  DnsBlockEntry,
  DnsBlockStats,
  NetworkUsageStats,
  NetworkInterfaceStats,
  ScanResult,
  QuarantineEntry,
  IntegrityCheckResult,
  SystemUser,
  PermissionRisk,
  ServiceInfo,
  ProcessInfo,
  VpnProfile,
  NmapResult,
  WireguardKeyPair,
  WireguardConfigInput,
  WireguardTelemetry,
  Alert,
  LogRecord,
  LogFilters,
  DependencyInfo,
  BackendReadiness,
} from '../types';

// Dashboard
export const getDashboardStatus = () =>
  invoke<DashboardStatus>('get_dashboard_status');

// Privileged backend readiness
export const getBackendReadiness = () =>
  invoke<BackendReadiness>('get_backend_readiness');

// System Info
export const getSystemInfo = () =>
  invoke<SystemInfo>('get_system_info');

// Network
export const getNetworkDevices = () =>
  invoke<NetworkDevice[]>('get_network_devices');

export const getNetworkInfo = () =>
  invoke<NetworkInfo>('get_network_info');

export const getActiveConnections = () =>
  invoke<ActiveConnection[]>('get_active_connections');

export const getOpenPorts = () =>
  invoke<OpenPort[]>('get_open_ports');

export const toggleFirewall = (enable: boolean) =>
  invoke<FirewallStatus>('toggle_firewall', { enable });

export const getDnsBlockList = (category?: string) =>
  invoke<DnsBlockEntry[]>('get_dns_block_list', { category });

export const getDnsBlockStats = () =>
  invoke<DnsBlockStats>('get_dns_block_stats');

export const checkDnsPrivileges = () =>
  invoke<boolean>('check_dns_privileges');

export const setupDnsPrivileges = () =>
  invoke<DnsBlockStats>('setup_dns_privileges');

export const addDnsBlockEntry = (domain: string, category?: string) =>
  invoke<DnsBlockEntry[]>('add_dns_block_entry', { domain, category });

export const removeDnsBlockEntry = (domain: string) =>
  invoke<DnsBlockEntry[]>('remove_dns_block_entry', { domain });

export const toggleDnsCategory = (category: string, enabled: boolean) =>
  invoke<DnsBlockStats>('toggle_dns_category', { category, enabled });

export const setDnsEntryEnabled = (domain: string, enabled: boolean) =>
  invoke<DnsBlockEntry[]>('set_dns_entry_enabled', { domain, enabled });

export const setDnsEntriesEnabled = (domains: string[], enabled: boolean) =>
  invoke<DnsBlockEntry[]>('set_dns_entries_enabled', { domains, enabled });

export const importDnsBlocklist = (category: string) =>
  invoke<DnsBlockStats>('import_dns_blocklist', { category });

// Network Usage
export const getNetworkUsage = () =>
  invoke<NetworkUsageStats>('get_network_usage');

export const getLiveNetworkUsage = () =>
  invoke<NetworkInterfaceStats[]>('get_live_network_usage');

export const resetNetworkUsage = () =>
  invoke<void>('reset_network_usage');

// File Security
export const startFileScan = (path: string) =>
  invoke<void>('start_file_scan', { path });

export const getLastScanResult = () =>
  invoke<ScanResult>('get_last_scan_result');

export const getQuarantineList = () =>
  invoke<QuarantineEntry[]>('get_quarantine_list');

export const quarantineFile = (filePath: string) =>
  invoke<void>('quarantine_file', { filePath });

export const restoreQuarantine = (entryId: string) =>
  invoke<void>('restore_quarantine', { entryId });

export const deleteQuarantine = (entryId: string) =>
  invoke<void>('delete_quarantine', { entryId });

export const setIntegrityBaseline = (directory: string) =>
  invoke<void>('set_integrity_baseline', { directory });

export const runIntegrityCheck = (directory: string) =>
  invoke<IntegrityCheckResult>('run_integrity_check', { directory });

// Users
export const getSystemUsers = () =>
  invoke<SystemUser[]>('get_system_users');

export const runPermissionAudit = () =>
  invoke<PermissionRisk[]>('run_permission_audit');

// Services
export const getServices = () =>
  invoke<ServiceInfo[]>('get_services');

export const getProcesses = () =>
  invoke<ProcessInfo[]>('get_processes');

export const setServiceStartup = (name: string, enable: boolean) =>
  invoke<void>('set_service_startup', { name, enable });

// VPN
export const getVpnProfiles = () =>
  invoke<VpnProfile[]>('get_vpn_profiles');

export const connectVpn = (name: string) =>
  invoke<VpnProfile>('connect_vpn', { name });

export const disconnectVpn = (name: string) =>
  invoke<VpnProfile>('disconnect_vpn', { name });

export const setKillSwitch = (enable: boolean) =>
  invoke<void>('set_kill_switch', { enable });

export const setVpnAutoconnect = (name: string, enable: boolean) =>
  invoke<void>('set_vpn_autoconnect', { name, enable });

// Nmap
export const nmapScanServices = (ip: string) =>
  invoke<NmapResult[]>('nmap_scan_services', { ip });

export const nmapScanPorts = (ip: string) =>
  invoke<NmapResult[]>('nmap_scan_ports', { ip });

// WireGuard
export const generateWireguardKeys = () =>
  invoke<WireguardKeyPair>('generate_wireguard_keys');

export const writeWireguardConfig = (config: WireguardConfigInput) =>
  invoke<void>('write_wireguard_config', { config });

export const wireguardUp = (name?: string) =>
  invoke<void>('wireguard_up', { name });

export const wireguardDown = (name?: string) =>
  invoke<void>('wireguard_down', { name });

export const getWireguardTelemetry = (name?: string) =>
  invoke<WireguardTelemetry[]>('get_wireguard_telemetry', { name });

// Alerts
export const getAlerts = (page: number) =>
  invoke<Alert[]>('get_alerts', { page });

export const acknowledgeAlert = (id: string) =>
  invoke<void>('acknowledge_alert', { id });

// Onboarding
export const checkDependencies = () =>
  invoke<DependencyInfo[]>('check_dependencies');

export const getDependencyInstallGuidance = () =>
  invoke<string>('get_dependency_install_guidance');

// Logs
export const getLogs = (page: number, filters?: LogFilters) =>
  invoke<LogRecord[]>('get_logs', {
    page,
    module: filters?.module,
    from: filters?.from,
    to: filters?.to,
    keyword: filters?.keyword,
  });

export const exportLogs = (path: string, filters?: LogFilters) =>
  invoke<string>('export_logs', {
    path,
    module: filters?.module,
    from: filters?.from,
    to: filters?.to,
    keyword: filters?.keyword,
  });
