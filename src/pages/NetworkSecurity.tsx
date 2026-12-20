import { useState, useCallback, useEffect } from 'react';
import {
  Shield, ShieldOff, RefreshCw,
  Network, Globe, Server, Activity,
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
  setDnsEntryEnabled,
  setDnsEntriesEnabled,
  toggleDnsCategory,
  importDnsBlocklist,
  getNetworkUsage,
} from '../hooks/useBackend';
import { useSecurityStore } from '../store/useSecurityStore';
import { usePrivilegedAvailable } from '../hooks/usePrivilegedAvailable';
import ErrorBanner from '../components/ErrorBanner';
import DevicesPanel from '../components/network/DevicesPanel';
import ConnectionsPanel from '../components/network/ConnectionsPanel';
import PortsPanel from '../components/network/PortsPanel';
import FirewallPanel from '../components/network/FirewallPanel';
import DnsPanel from '../components/network/DnsPanel';
import UsagePanel from '../components/network/UsagePanel';
import type {
  NetworkDevice, NetworkInfo, ActiveConnection, OpenPort,
  DnsBlockEntry, DnsBlockStats, NetworkUsageStats,
} from '../types';

type Tab = 'devices' | 'connections' | 'ports' | 'firewall' | 'dns' | 'usage';

const TABS: { id: Tab; label: string; icon: React.ReactNode }[] = [
  { id: 'devices',     label: 'Devices',      icon: <Network size={14} /> },
  { id: 'connections', label: 'Connections',   icon: <Globe size={14} /> },
  { id: 'ports',       label: 'Open Ports',    icon: <Server size={14} /> },
  { id: 'firewall',    label: 'Firewall',      icon: <Shield size={14} /> },
  { id: 'dns',         label: 'DNS Block',     icon: <ShieldOff size={14} /> },
  { id: 'usage',       label: 'Usage',         icon: <Activity size={14} /> },
];

const NetworkSecurity = () => {
  const {
    firewallEnabled,
    firewallStatusKnown,
    setFirewallEnabled,
    setError,
    clearError,
  } = useSecurityStore();
  const privilegedAvailable = usePrivilegedAvailable();
  const [activeTab, setActiveTab] = useState<Tab>('devices');

  const [networkInfo, setNetworkInfo] = useState<NetworkInfo | null>(null);
  const [devices, setDevices] = useState<NetworkDevice[]>([]);
  const [connections, setConnections] = useState<ActiveConnection[]>([]);
  const [ports, setPorts] = useState<OpenPort[]>([]);
  const [dnsBlockList, setDnsBlockList] = useState<DnsBlockEntry[]>([]);
  const [dnsStats, setDnsStats] = useState<DnsBlockStats | null>(null);
  const [dnsNeedsSetup, setDnsNeedsSetup] = useState(false);
  const [loading, setLoading] = useState(true);
  const [firewallToggling, setFirewallToggling] = useState(false);
  const [usageStats, setUsageStats] = useState<NetworkUsageStats | null>(null);

  const fetchAll = useCallback(async () => {
    setLoading(true);
    try {
      const [info, devs, conns, openPorts, dnsList, dnsStat, usage] = await Promise.all([
        getNetworkInfo().catch(() => null),
        getNetworkDevices().catch(() => []),
        getActiveConnections().catch(() => []),
        getOpenPorts().catch(() => []),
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

  const handleFirewallToggle = async () => {
    setFirewallToggling(true);
    try {
      const result = await toggleFirewall(!firewallEnabled);
      setFirewallEnabled(result.enabled);
      clearError('network-firewall');
    } catch (err) {
      setError('network-firewall', String(err));
    } finally {
      setFirewallToggling(false);
    }
  };

  const handleAddDomain = async (domain: string, category: string) => {
    try {
      const updated = await addDnsBlockEntry(domain, category);
      setDnsBlockList(updated);
      const stats = await getDnsBlockStats();
      setDnsStats(stats);
      clearError('network-dns');
    } catch (err) {
      setError('network-dns', String(err));
    }
  };

  const handleRemoveDomain = async (domain: string) => {
    try {
      const updated = await removeDnsBlockEntry(domain);
      setDnsBlockList(updated);
      const stats = await getDnsBlockStats();
      setDnsStats(stats);
      clearError('network-dns');
    } catch (err) {
      setError('network-dns', String(err));
    }
  };

  const handleToggleCategory = async (category: string, enabled: boolean) => {
    try {
      const stats = await toggleDnsCategory(category, enabled);
      setDnsStats(stats);
      const list = await getDnsBlockList();
      setDnsBlockList(list);
      clearError('network-dns');
    } catch (err) {
      setError('network-dns', String(err));
    }
  };

  // Returns whether the change succeeded so callers can keep the selection
  // (and show it as failed) instead of clearing it as if everything worked.
  const handleSetEntryEnabled = async (domain: string, enabled: boolean) => {
    try {
      const list = await setDnsEntryEnabled(domain, enabled);
      setDnsBlockList(list);
      const stats = await getDnsBlockStats();
      setDnsStats(stats);
      clearError('network-dns');
      return true;
    } catch (err) {
      setError('network-dns', String(err));
      return false;
    }
  };

  const handleSetEntriesEnabled = async (domains: string[], enabled: boolean) => {
    try {
      const list = await setDnsEntriesEnabled(domains, enabled);
      setDnsBlockList(list);
      const stats = await getDnsBlockStats();
      setDnsStats(stats);
      clearError('network-dns');
      return true;
    } catch (err) {
      setError('network-dns', String(err));
      return false;
    }
  };

  const handleImportBlocklist = async () => {
    try {
      const stats = await importDnsBlocklist('all');
      setDnsStats(stats);
      const list = await getDnsBlockList();
      setDnsBlockList(list);
      clearError('network-dns');
    } catch (err) {
      setError('network-dns', String(err));
    }
  };

  const handleSetupDns = async () => {
    try {
      const stats = await setupDnsPrivileges();
      setDnsStats(stats);
      setDnsNeedsSetup(stats.needsSetup);
      const list = await getDnsBlockList();
      setDnsBlockList(list);
      clearError('network-dns');
    } catch (err) {
      setError('network-dns', String(err));
    }
  };

  return (
    <div className="net-page" style={{ padding: '24px' }}>
      <ErrorBanner module="network" />
      <ErrorBanner module="network-dns" />
      <ErrorBanner module="network-firewall" />
      <ErrorBanner module="network-usage" />

      <div className="net-header">
        <h1 className="net-title">Network Security</h1>
        <button className="net-refresh-btn" onClick={fetchAll} disabled={loading} title="Refresh">
          <RefreshCw size={16} className={loading ? 'spin' : ''} />
          Refresh
        </button>
      </div>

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

      <div className="net-tab-panel">
        {activeTab === 'devices' && <DevicesPanel networkInfo={networkInfo} devices={devices} />}
        {activeTab === 'connections' && <ConnectionsPanel connections={connections} />}
        {activeTab === 'ports' && <PortsPanel ports={ports} />}
        {activeTab === 'firewall' && (
          <FirewallPanel
            firewallEnabled={firewallEnabled}
            firewallStatusKnown={firewallStatusKnown}
            firewallToggling={firewallToggling}
            disabled={!privilegedAvailable}
            onToggle={handleFirewallToggle}
          />
        )}
        {activeTab === 'dns' && (
          <DnsPanel
            dnsBlockList={dnsBlockList}
            dnsStats={dnsStats}
            dnsNeedsSetup={dnsNeedsSetup}
            privilegedAvailable={privilegedAvailable}
            onSetup={handleSetupDns}
            onAdd={handleAddDomain}
            onRemove={handleRemoveDomain}
            onToggleCategory={handleToggleCategory}
            onSetEntryEnabled={handleSetEntryEnabled}
            onSetEntriesEnabled={handleSetEntriesEnabled}
            onImport={handleImportBlocklist}
          />
        )}
        {activeTab === 'usage' && (
          <UsagePanel usageStats={usageStats} onStatsChange={setUsageStats} />
        )}
      </div>
    </div>
  );
};

export default NetworkSecurity;
