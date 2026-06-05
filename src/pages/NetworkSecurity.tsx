import { useState, useCallback, useEffect } from 'react';
import {
  Shield, ShieldOff, Plus, Trash2, RefreshCw, AlertTriangle,
  Wifi, Network, Globe, Server, Activity, ArrowDown, ArrowUp,
  Download, Filter, ShieldCheck, ShieldAlert, Ban,
} from 'lucide-react';
import {
  getNetworkDevices,
  getNetworkInfo,
  getActiveConnections,
  getOpenPorts,
  toggleFirewall,
  getDnsBlockList,
  getDnsBlockStats,
  setupDnsPrivileges,
  addDnsBlockEntry,
  removeDnsBlockEntry,
  toggleDnsCategory,
  importDnsBlocklist,
  getNetworkUsage,
  getLiveNetworkUsage,
  resetNetworkUsage,
} from '../hooks/useBackend';
import { useSecurityStore } from '../store/useSecurityStore';
import ErrorBanner from '../components/ErrorBanner';
import type { NetworkDevice, NetworkInfo, ActiveConnection, OpenPort, DnsBlockEntry, DnsBlockStats, NetworkUsageStats, NetworkInterfaceStats } from '../types';

type Tab = 'devices' | 'connections' | 'ports' | 'firewall' | 'dns' | 'usage';

const TABS: { id: Tab; label: string; icon: React.ReactNode }[] = [
  { id: 'devices',     label: 'Devices',      icon: <Network size={14} /> },
  { id: 'connections', label: 'Connections',   icon: <Globe size={14} /> },
  { id: 'ports',       label: 'Open Ports',    icon: <Server size={14} /> },
  { id: 'firewall',    label: 'Firewall',      icon: <Shield size={14} /> },
  { id: 'dns',         label: 'DNS Block',     icon: <ShieldOff size={14} /> },
  { id: 'usage',       label: 'Usage',         icon: <Activity size={14} /> },
];

type UsagePeriod = 'day' | 'week' | 'month';

function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}

function maxBytes(items: { bytesSent: number; bytesReceived: number }[]): number {
  return Math.max(...items.flatMap(i => [i.bytesSent, i.bytesReceived]), 1);
}

const NetworkSecurity = () => {
  const { firewallEnabled, setFirewallEnabled, setError, clearError } = useSecurityStore();
  const [activeTab, setActiveTab] = useState<Tab>('devices');

  const [networkInfo, setNetworkInfo] = useState<NetworkInfo | null>(null);
  const [devices, setDevices] = useState<NetworkDevice[]>([]);
  const [connections, setConnections] = useState<ActiveConnection[]>([]);
  const [ports, setPorts] = useState<OpenPort[]>([]);
  const [dnsBlockList, setDnsBlockList] = useState<DnsBlockEntry[]>([]);
  const [dnsStats, setDnsStats] = useState<DnsBlockStats | null>(null);
  const [dnsNeedsSetup, setDnsNeedsSetup] = useState(false);
  const [dnsCategoryFilter, setDnsCategoryFilter] = useState<string>('all');
  const [newDomain, setNewDomain] = useState('');
  const [newDomainCategory, setNewDomainCategory] = useState('custom');
  const [loading, setLoading] = useState(true);
  const [firewallToggling, setFirewallToggling] = useState(false);
  const [dnsAdding, setDnsAdding] = useState(false);
  const [dnsToggling, setDnsToggling] = useState<string | null>(null);

  const [usageStats, setUsageStats] = useState<NetworkUsageStats | null>(null);
  const [usagePeriod, setUsagePeriod] = useState<UsagePeriod>('day');
  const [liveUsage, setLiveUsage] = useState<NetworkInterfaceStats[]>([]);

  const fetchAll = useCallback(async () => {
    setLoading(true);
    try {
      const [info, devs, conns, openPorts, dnsList, dnsStat, usage] = await Promise.all([
        getNetworkInfo().catch(() => null),
        getNetworkDevices(),
        getActiveConnections(),
        getOpenPorts(),
        getDnsBlockList().catch(() => []),
        getDnsBlockStats().catch(() => null),
        getNetworkUsage().catch(() => null),
      ]);
      setNetworkInfo(info);
      setDevices(devs);
      setConnections(conns);
      setPorts(openPorts);
      setDnsBlockList(dnsList);
      setDnsStats(dnsStat);
      setDnsNeedsSetup(dnsStat?.needsSetup ?? false);
      setUsageStats(usage);
      clearError('network');
    } catch (err) {
      setError('network', String(err));
    } finally {
      setLoading(false);
    }
  }, [clearError, setError]);

  useEffect(() => { fetchAll(); }, [fetchAll]);

  // Poll live network usage every 2 seconds when on the usage tab
  useEffect(() => {
    if (activeTab !== 'usage') return;
    let mounted = true;
    const poll = async () => {
      try {
        const stats = await getLiveNetworkUsage();
        if (mounted) setLiveUsage(stats);
      } catch {
        /* ignore live-poll errors */
      }
    };
    poll();
    const id = setInterval(poll, 2000);
    return () => { mounted = false; clearInterval(id); };
  }, [activeTab]);

  const handleFirewallToggle = async () => {
    setFirewallToggling(true);
    try {
      const result = await toggleFirewall(!firewallEnabled);
      setFirewallEnabled(result.enabled);
    } catch (err) {
      setError('network-firewall', String(err));
    } finally {
      setFirewallToggling(false);
    }
  };

  const handleAddDomain = async () => {
    const domain = newDomain.trim();
    if (!domain) return;
    setDnsAdding(true);
    try {
      const updated = await addDnsBlockEntry(domain, newDomainCategory);
      setDnsBlockList(updated);
      setNewDomain('');
      // Refresh stats
      const stats = await getDnsBlockStats();
      setDnsStats(stats);
    } catch (err) {
      setError('network-dns', String(err));
    } finally {
      setDnsAdding(false);
    }
  };

  const handleRemoveDomain = async (domain: string) => {
    try {
      const updated = await removeDnsBlockEntry(domain);
      setDnsBlockList(updated);
      const stats = await getDnsBlockStats();
      setDnsStats(stats);
    } catch (err) {
      setError('network-dns', String(err));
    }
  };

  const handleToggleCategory = async (category: string, enabled: boolean) => {
    setDnsToggling(category);
    try {
      const stats = await toggleDnsCategory(category, enabled);
      setDnsStats(stats);
      // Refresh list
      const list = await getDnsBlockList(dnsCategoryFilter === 'all' ? undefined : dnsCategoryFilter);
      setDnsBlockList(list);
    } catch (err) {
      setError('network-dns', String(err));
    } finally {
      setDnsToggling(null);
    }
  };

  const handleImportBlocklist = async () => {
    setDnsAdding(true);
    try {
      const stats = await importDnsBlocklist('all');
      setDnsStats(stats);
      const list = await getDnsBlockList();
      setDnsBlockList(list);
    } catch (err) {
      setError('network-dns', String(err));
    } finally {
      setDnsAdding(false);
    }
  };

  const handleSetupDns = async () => {
    setDnsAdding(true);
    try {
      const stats = await setupDnsPrivileges();
      setDnsStats(stats);
      setDnsNeedsSetup(false);
      clearError('network-dns');
    } catch (err) {
      setError('network-dns', String(err));
    } finally {
      setDnsAdding(false);
    }
  };

  const handleFilterChange = async (cat: string) => {
    setDnsCategoryFilter(cat);
    try {
      const list = await getDnsBlockList(cat === 'all' ? undefined : cat);
      setDnsBlockList(list);
    } catch (err) {
      setError('network-dns', String(err));
    }
  };

  const handleResetUsage = async () => {
    try {
      await resetNetworkUsage();
      const usage = await getNetworkUsage();
      setUsageStats(usage);
    } catch (err) {
      setError('network-usage', String(err));
    }
  };

  const usageData = usageStats
    ? (usagePeriod === 'day' ? usageStats.daily
      : usagePeriod === 'week' ? usageStats.weekly
      : usageStats.monthly)
    : [];
  const maxVal = maxBytes(usageData);

  return (
    <div className="net-page">
      {/* Error banners */}
      <ErrorBanner module="network" />
      <ErrorBanner module="network-dns" />
      <ErrorBanner module="network-firewall" />
      <ErrorBanner module="network-usage" />

      {/* Page header */}
      <div className="net-header">
        <h1 className="net-title">Network Security</h1>
        <button className="net-refresh-btn" onClick={fetchAll} disabled={loading} title="Refresh">
          <RefreshCw size={16} className={loading ? 'spin' : ''} />
          Refresh
        </button>
      </div>

      {/* Tab bar */}
      <div className="net-tabs" role="tablist">
        {TABS.map(({ id, label, icon }) => (
          <button
            key={id}
            role="tab"
            aria-selected={activeTab === id}
            className={`net-tab${activeTab === id ? ' net-tab--active' : ''}`}
            onClick={() => setActiveTab(id)}
          >
            {icon}
            {label}
          </button>
        ))}
      </div>

      {/* Tab panels */}
      <div className="net-tab-panel">

        {/* ── Devices ── */}
        {activeTab === 'devices' && (
          <div className="net-tab-content">
            {networkInfo && (
              <div className="net-conn-card">
                <span className="net-conn-icon">
                  {networkInfo.connectionType === 'wifi'
                    ? <Wifi size={22} style={{ color: 'var(--color-safe)' }} />
                    : <Network size={22} style={{ color: 'var(--color-safe)' }} />}
                </span>
                <div className="net-conn-info">
                  <span className="net-conn-name">
                    {networkInfo.connectionType === 'wifi' ? 'Wi-Fi' : 'Ethernet'}
                    {' — '}
                    {networkInfo.interfaceName}
                  </span>
                  <span className="net-conn-meta">
                    {networkInfo.ipAddress}
                  </span>
                </div>
                <span className="net-conn-badge">Connected</span>
              </div>
            )}

            <section className="net-section">
              <div className="net-section-header">
                <h2 className="net-section-title">Connected Devices</h2>
                <span className="net-badge">{devices.length}</span>
              </div>
              <div className="net-table-wrap">
                <table className="net-table">
                  <thead>
                    <tr>
                      <th>IP Address</th>
                      <th>Hostname</th>
                      <th>MAC Address</th>
                      <th>Vendor</th>
                      <th>Device Type</th>
                    </tr>
                  </thead>
                  <tbody>
                    {devices.length === 0 ? (
                      <tr><td colSpan={5} className="net-empty">No devices found</td></tr>
                    ) : devices.map((d) => (
                      <tr key={d.ip}>
                        <td className="net-mono">{d.ip}</td>
                        <td>{d.hostname || '—'}</td>
                        <td className="net-mono net-muted">{d.macAddress || '—'}</td>
                        <td className="net-muted">{d.vendor || '—'}</td>
                        <td>
                          {d.deviceType
                            ? <span className="net-proto-badge">{d.deviceType}</span>
                            : '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </div>
        )}

        {/* ── Active Connections ── */}
        {activeTab === 'connections' && (
          <section className="net-section">
            <div className="net-section-header">
              <h2 className="net-section-title">Active Connections</h2>
              <span className="net-badge">{connections.length}</span>
            </div>
            <div className="net-table-wrap">
              <table className="net-table">
                <thead>
                  <tr>
                    <th>Protocol</th>
                    <th>Local Address</th>
                    <th>Remote Address</th>
                    <th>State</th>
                    <th>Process</th>
                  </tr>
                </thead>
                <tbody>
                  {connections.length === 0 ? (
                    <tr><td colSpan={5} className="net-empty">No active connections</td></tr>
                  ) : connections.map((c, i) => (
                    <tr key={i}>
                      <td><span className="net-proto-badge">{c.protocol.toUpperCase()}</span></td>
                      <td className="net-mono">{c.localAddress}</td>
                      <td className="net-mono">{c.remoteAddress}</td>
                      <td>
                        <span className={`net-state-badge net-state-badge--${c.state.toLowerCase()}`}>
                          {c.state}
                        </span>
                      </td>
                      <td className="net-muted">{c.processName || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {/* ── Open Ports ── */}
        {activeTab === 'ports' && (
          <section className="net-section">
            <div className="net-section-header">
              <h2 className="net-section-title">Open Ports</h2>
              <span className="net-badge">{ports.length}</span>
            </div>
            <div className="net-table-wrap">
              <table className="net-table">
                <thead>
                  <tr>
                    <th>Port</th>
                    <th>Protocol</th>
                    <th>Process</th>
                  </tr>
                </thead>
                <tbody>
                  {ports.length === 0 ? (
                    <tr><td colSpan={3} className="net-empty">No open ports</td></tr>
                  ) : ports.map((p, i) => (
                    <tr key={i}>
                      <td className="net-mono net-port">{p.port}</td>
                      <td><span className="net-proto-badge">{p.protocol.toUpperCase()}</span></td>
                      <td className="net-muted">{p.processName || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {/* ── Firewall ── */}
        {activeTab === 'firewall' && (
          <section className="net-section">
            <div className="net-section-header">
              <h2 className="net-section-title">Firewall</h2>
            </div>
            <div className="net-firewall-row">
              {firewallEnabled
                ? <Shield size={20} style={{ color: 'var(--color-safe)' }} />
                : <ShieldOff size={20} style={{ color: 'var(--color-danger)' }} />}
              <span className="net-firewall-label">
                UFW Firewall is{' '}
                <strong style={{ color: firewallEnabled ? 'var(--color-safe)' : 'var(--color-danger)' }}>
                  {firewallEnabled ? 'enabled' : 'disabled'}
                </strong>
              </span>
              <button
                className={`net-toggle ${firewallEnabled ? 'net-toggle--on' : 'net-toggle--off'}`}
                onClick={handleFirewallToggle}
                disabled={firewallToggling}
                aria-pressed={firewallEnabled}
                aria-label="Toggle firewall"
              >
                <span className="net-toggle-thumb" />
              </button>
            </div>
          </section>
        )}

        {/* ── DNS Block List ── */}
        {activeTab === 'dns' && (
          <section className="net-section">
            {/* Onboarding card */}
            {dnsNeedsSetup && (
              <div className="net-dns-onboarding">
                <div className="net-dns-onboarding-icon">
                  <ShieldAlert size={24} />
                </div>
                <div className="net-dns-onboarding-body">
                  <h3 className="net-dns-onboarding-title">Set Up DNS Blocking</h3>
                  <p className="net-dns-onboarding-text">
                    DNS blocking needs permission to modify system DNS files.
                    Click below to set this up once — after that, blocking works silently without any password prompts.
                  </p>
                </div>
                <button
                  className="net-btn-primary"
                  onClick={handleSetupDns}
                  disabled={dnsAdding}
                >
                  <ShieldCheck size={14} />
                  {dnsAdding ? 'Setting up...' : 'Enable DNS Blocking'}
                </button>
              </div>
            )}

            {/* Stats header */}
            <div className="net-section-header">
              <h2 className="net-section-title">DNS Block</h2>
              <div className="net-dns-meta">
                {dnsStats && (
                  <span className={`net-dns-mode net-dns-mode--${dnsStats.mode}`}>
                    {dnsStats.mode === 'dnsmasq'
                      ? <><ShieldCheck size={14} /> dnsmasq</>
                      : dnsStats.mode === 'hosts'
                        ? <><ShieldAlert size={14} /> /etc/hosts</>
                        : <><Ban size={14} /> not active</>}
                  </span>
                )}
                <span className="net-badge">{dnsStats?.totalBlocked ?? dnsBlockList.length}</span>
              </div>
            </div>

            {/* Category cards */}
            {dnsStats && dnsStats.categories.length > 0 && (
              <div className="net-dns-categories">
                {dnsStats.categories.map((cat) => (
                  <div key={cat.id} className={`net-dns-cat-card${cat.enabled ? ' net-dns-cat-card--active' : ''}`}>
                    <div className="net-dns-cat-header">
                      <span className="net-dns-cat-name">{cat.name}</span>
                      <span className="net-dns-cat-count">{cat.count}</span>
                    </div>
                    <span className="net-dns-cat-desc">{cat.description}</span>
                    <button
                      className={`net-toggle net-toggle--small ${cat.enabled ? 'net-toggle--on' : 'net-toggle--off'}`}
                      onClick={() => handleToggleCategory(cat.id, !cat.enabled)}
                      disabled={dnsToggling === cat.id}
                      aria-pressed={cat.enabled}
                      title={cat.enabled ? 'Disable category' : 'Enable category'}
                    >
                      <span className="net-toggle-thumb" />
                    </button>
                  </div>
                ))}
              </div>
            )}

            {/* Actions row */}
            <div className="net-dns-actions">
              <div className="net-dns-add">
                <input
                  className="net-input"
                  type="text"
                  placeholder="Enter domain to block (e.g. ads.example.com)"
                  value={newDomain}
                  onChange={(e) => setNewDomain(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && handleAddDomain()}
                  disabled={dnsAdding}
                  aria-label="Domain to block"
                />
                <select
                  className="net-select"
                  value={newDomainCategory}
                  onChange={(e) => setNewDomainCategory(e.target.value)}
                  disabled={dnsAdding}
                  aria-label="Category"
                >
                  <option value="custom">Custom</option>
                  <option value="ads">Ads</option>
                  <option value="malware">Malware</option>
                  <option value="tracking">Tracking</option>
                  <option value="social">Social</option>
                </select>
                <button
                  className="net-btn-primary"
                  onClick={handleAddDomain}
                  disabled={dnsAdding || !newDomain.trim()}
                >
                  <Plus size={14} />
                  Add
                </button>
              </div>
              <div className="net-dns-import">
                <button
                  className="net-btn-secondary"
                  onClick={handleImportBlocklist}
                  disabled={dnsAdding}
                  title="Import built-in curated blocklists"
                >
                  <Download size={14} />
                  Import Blocklists
                </button>
              </div>
            </div>

            {/* Filter bar */}
            <div className="net-dns-filter">
              <Filter size={14} className="net-dns-filter-icon" />
              <div className="net-dns-filter-tabs">
                {['all', 'ads', 'malware', 'tracking', 'social', 'custom'].map((cat) => (
                  <button
                    key={cat}
                    className={`net-dns-filter-tab${dnsCategoryFilter === cat ? ' net-dns-filter-tab--active' : ''}`}
                    onClick={() => handleFilterChange(cat)}
                  >
                    {cat === 'all' ? 'All' : cat.charAt(0).toUpperCase() + cat.slice(1)}
                  </button>
                ))}
              </div>
            </div>

            {/* Domain table */}
            <div className="net-table-wrap">
              <table className="net-table">
                <thead>
                  <tr>
                    <th>Domain</th>
                    <th>Category</th>
                    <th>Source</th>
                    <th>Added</th>
                    <th style={{ width: 48 }}></th>
                  </tr>
                </thead>
                <tbody>
                  {dnsBlockList.length === 0 ? (
                    <tr><td colSpan={5} className="net-empty">
                      {dnsStats && dnsStats.totalBlocked === 0
                        ? 'No blocked domains. Import a blocklist to get started.'
                        : 'No domains in this category.'}
                    </td></tr>
                  ) : dnsBlockList.map((entry) => (
                    <tr key={entry.domain} className={!entry.enabled ? 'net-row-disabled' : ''}>
                      <td className="net-mono">
                        {!entry.enabled && <Ban size={12} style={{ marginRight: 4, opacity: 0.5 }} />}
                        {entry.domain}
                      </td>
                      <td>
                        <span className={`net-proto-badge net-proto-badge--${entry.category}`}>
                          {entry.category}
                        </span>
                      </td>
                      <td className="net-muted">{entry.source}</td>
                      <td className="net-muted">
                        {entry.addedAt ? new Date(entry.addedAt).toLocaleDateString() : '—'}
                      </td>
                      <td>
                        <button
                          className="net-icon-btn net-icon-btn--danger"
                          onClick={() => handleRemoveDomain(entry.domain)}
                          title={`Remove ${entry.domain}`}
                          aria-label={`Remove ${entry.domain}`}
                        >
                          <Trash2 size={14} />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {/* ── Usage ── */}
        {activeTab === 'usage' && (
          <section className="net-section">
            <div className="net-usage-header">
              <h2 className="net-section-title">Data Usage</h2>
              <div className="net-usage-totals">
                {(() => {
                  const stats = usageStats;
                  if (!stats) return null;
                  const received = usagePeriod === 'day' ? stats.dailyTotalReceived
                    : usagePeriod === 'week' ? stats.weeklyTotalReceived
                    : stats.monthlyTotalReceived;
                  const sent = usagePeriod === 'day' ? stats.dailyTotalSent
                    : usagePeriod === 'week' ? stats.weeklyTotalSent
                    : stats.monthlyTotalSent;
                  return (<>
                    <div className="net-usage-total-item">
                      <span className="net-usage-total-label">Downloaded</span>
                      <span className="net-usage-total-value" style={{ color: 'var(--color-safe)' }}>
                        {formatBytes(received)}
                      </span>
                    </div>
                    <div className="net-usage-total-item">
                      <span className="net-usage-total-label">Uploaded</span>
                      <span className="net-usage-total-value" style={{ color: '#818cf8' }}>
                        {formatBytes(sent)}
                      </span>
                    </div>
                    <div className="net-usage-total-item">
                      <span className="net-usage-total-label">Total</span>
                      <span className="net-usage-total-value">
                        {formatBytes(sent + received)}
                      </span>
                    </div>
                  </>);
                })()}
              </div>
            </div>

            {/* Live Usage */}
            <div className="net-section-header" style={{ marginTop: 16 }}>
              <h2 className="net-section-title">Live Usage</h2>
            </div>
            {liveUsage.length === 0 ? (
              <div className="net-usage-empty">
                <Activity size={20} className="net-usage-empty-icon" />
                <span className="net-muted">No interfaces detected</span>
              </div>
            ) : (
              <div className="net-table-wrap">
                <table className="net-table">
                  <thead>
                    <tr>
                      <th>Interface</th>
                      <th>Type</th>
                      <th>Network</th>
                      <th>Download / s</th>
                      <th>Upload / s</th>
                    </tr>
                  </thead>
                  <tbody>
                    {liveUsage.map((iface) => (
                      <tr key={iface.interfaceName}>
                        <td className="net-mono">{iface.interfaceName}</td>
                        <td>
                          <span className={`net-proto-badge net-proto-badge--${iface.connectionType}`}>
                            {iface.connectionType === 'wifi' ? 'Wi-Fi'
                              : iface.connectionType === 'ethernet' ? 'Ethernet'
                              : iface.connectionType}
                          </span>
                        </td>
                        <td className="net-muted">{iface.ssid || '—'}</td>
                        <td style={{ color: 'var(--color-safe)' }}>
                          <ArrowDown size={12} style={{ marginRight: 4, verticalAlign: 'middle' }} />
                          {formatBytes(iface.bytesReceivedPerSec)}/s
                        </td>
                        <td style={{ color: '#818cf8' }}>
                          <ArrowUp size={12} style={{ marginRight: 4, verticalAlign: 'middle' }} />
                          {formatBytes(iface.bytesSentPerSec)}/s
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {/* By Connection */}
            {usageStats && usageStats.byConnection.length > 0 && (
              <>
                <div className="net-section-header" style={{ marginTop: 24 }}>
                  <h2 className="net-section-title">By Connection (30 days)</h2>
                </div>
                <div className="net-table-wrap">
                  <table className="net-table">
                    <thead>
                      <tr>
                        <th>Type</th>
                        <th>Network</th>
                        <th>Downloaded</th>
                        <th>Uploaded</th>
                        <th>Total</th>
                      </tr>
                    </thead>
                    <tbody>
                      {usageStats.byConnection.map((conn, i) => (
                        <tr key={i}>
                          <td>
                            <span className={`net-proto-badge net-proto-badge--${conn.connectionType}`}>
                              {conn.connectionType === 'wifi' ? 'Wi-Fi'
                                : conn.connectionType === 'ethernet' ? 'Ethernet'
                                : conn.connectionType}
                            </span>
                          </td>
                          <td className="net-muted">{conn.ssid || '—'}</td>
                          <td style={{ color: 'var(--color-safe)' }}>{formatBytes(conn.totalReceived)}</td>
                          <td style={{ color: '#818cf8' }}>{formatBytes(conn.totalSent)}</td>
                          <td>{formatBytes(conn.totalSent + conn.totalReceived)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            )}

            <div className="net-usage-periods" style={{ marginTop: 24 }}>
              {(['day', 'week', 'month'] as UsagePeriod[]).map(p => (
                <button
                  key={p}
                  className={`net-usage-period-btn${usagePeriod === p ? ' net-usage-period-btn--active' : ''}`}
                  onClick={() => setUsagePeriod(p)}
                >
                  {p === 'day' ? 'Today' : p === 'week' ? 'This Week' : 'This Month'}
                </button>
              ))}
            </div>

            <div className="net-usage-legend">
              <div className="net-usage-legend-item">
                <div className="net-usage-legend-dot" style={{ background: '#22c55e' }} />
                Downloaded
              </div>
              <div className="net-usage-legend-item">
                <div className="net-usage-legend-dot" style={{ background: '#6366f1' }} />
                Uploaded
              </div>
            </div>

            {usageData.length === 0 ? (
              <div className="net-usage-empty">
                <Activity size={32} className="net-usage-empty-icon" />
                <span>No usage data available yet</span>
                <span className="net-muted" style={{ fontSize: 12 }}>Data is collected over time as your network is used</span>
              </div>
            ) : (
              <div className="net-usage-chart">
                <div className="net-usage-bar-wrap">
                  {usageData.map((item, i) => {
                    const sentHeight = (item.bytesSent / maxVal) * 100;
                    const recvHeight = (item.bytesReceived / maxVal) * 100;
                    return (
                      <div key={i} className="net-usage-bar-group" title={`${item.label}\n↓ ${formatBytes(item.bytesReceived)}\n↑ ${formatBytes(item.bytesSent)}`}>
                        <div className="net-usage-stacked-bar">
                          <div
                            className="net-usage-bar net-usage-bar--recv"
                            style={{ height: `${Math.max(recvHeight, 2)}%` }}
                          />
                          <div
                            className="net-usage-bar net-usage-bar--sent"
                            style={{ height: `${Math.max(sentHeight, 2)}%` }}
                          />
                        </div>
                        <span className="net-usage-bar-label">{item.label}</span>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            <div className="net-usage-reset-area">
              <button className="net-usage-reset-btn" onClick={handleResetUsage}>
                <AlertTriangle size={14} />
                Reset Usage Data
              </button>
            </div>
          </section>
        )}

      </div>
    </div>
  );
};

export default NetworkSecurity;
