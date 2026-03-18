import { useState, useCallback, useEffect } from 'react';
import {
  Shield, ShieldOff, Plus, Trash2, RefreshCw,
  Wifi, Network, Globe, Server,
} from 'lucide-react';
import {
  getNetworkDevices,
  getNetworkInfo,
  getActiveConnections,
  getOpenPorts,
  toggleFirewall,
  getDnsBlockList,
  addDnsBlockEntry,
  removeDnsBlockEntry,
} from '../hooks/useBackend';
import { useSecurityStore } from '../store/useSecurityStore';
import type { NetworkDevice, NetworkInfo, ActiveConnection, OpenPort, DnsBlockEntry } from '../types';

type Tab = 'devices' | 'connections' | 'ports' | 'firewall' | 'dns';

const TABS: { id: Tab; label: string; icon: React.ReactNode }[] = [
  { id: 'devices',     label: 'Devices',      icon: <Network size={14} /> },
  { id: 'connections', label: 'Connections',   icon: <Globe size={14} /> },
  { id: 'ports',       label: 'Open Ports',    icon: <Server size={14} /> },
  { id: 'firewall',    label: 'Firewall',      icon: <Shield size={14} /> },
  { id: 'dns',         label: 'DNS Block',     icon: <ShieldOff size={14} /> },
];

const NetworkSecurity = () => {
  const { firewallEnabled, setFirewallEnabled, setError, clearError } = useSecurityStore();
  const [activeTab, setActiveTab] = useState<Tab>('devices');

  const [networkInfo, setNetworkInfo] = useState<NetworkInfo | null>(null);
  const [devices, setDevices] = useState<NetworkDevice[]>([]);
  const [connections, setConnections] = useState<ActiveConnection[]>([]);
  const [ports, setPorts] = useState<OpenPort[]>([]);
  const [dnsBlockList, setDnsBlockList] = useState<DnsBlockEntry[]>([]);
  const [newDomain, setNewDomain] = useState('');
  const [loading, setLoading] = useState(true);
  const [firewallToggling, setFirewallToggling] = useState(false);
  const [dnsAdding, setDnsAdding] = useState(false);

  const fetchAll = useCallback(async () => {
    setLoading(true);
    try {
      const [info, devs, conns, openPorts, dnsList] = await Promise.all([
        getNetworkInfo().catch(() => null),
        getNetworkDevices(),
        getActiveConnections(),
        getOpenPorts(),
        getDnsBlockList(),
      ]);
      setNetworkInfo(info);
      setDevices(devs);
      setConnections(conns);
      setPorts(openPorts);
      setDnsBlockList(dnsList);
      clearError('network');
    } catch (err) {
      setError('network', String(err));
    } finally {
      setLoading(false);
    }
  }, [clearError, setError]);

  useEffect(() => { fetchAll(); }, [fetchAll]);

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
      const updated = await addDnsBlockEntry(domain);
      setDnsBlockList(updated);
      setNewDomain('');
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
    } catch (err) {
      setError('network-dns', String(err));
    }
  };

  return (
    <div className="net-page">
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
            {/* Current connection info card */}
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
    <th>Vendor</th>      {/* 👈 new */}
    <th>Device Type</th> {/* 👈 new */}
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
      <td className="net-muted">{d.vendor || '—'}</td>               {/* 👈 new */}
      <td>
        {d.deviceType
          ? <span className="net-proto-badge">{d.deviceType}</span>
          : '—'}
      </td>                                                            {/* 👈 new */}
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
            <div className="net-section-header">
              <h2 className="net-section-title">DNS Block List</h2>
              <span className="net-badge">{dnsBlockList.length}</span>
            </div>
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
              <button
                className="net-btn-primary"
                onClick={handleAddDomain}
                disabled={dnsAdding || !newDomain.trim()}
              >
                <Plus size={14} />
                Add
              </button>
            </div>
            <div className="net-table-wrap">
              <table className="net-table">
                <thead>
                  <tr>
                    <th>Domain</th>
                    <th>Added</th>
                    <th style={{ width: 48 }}></th>
                  </tr>
                </thead>
                <tbody>
                  {dnsBlockList.length === 0 ? (
                    <tr><td colSpan={3} className="net-empty">No blocked domains</td></tr>
                  ) : dnsBlockList.map((entry) => (
                    <tr key={entry.domain}>
                      <td className="net-mono">{entry.domain}</td>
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

      </div>
    </div>
  );
};

export default NetworkSecurity;
