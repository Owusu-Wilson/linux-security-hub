import { useState, useEffect } from 'react';
import { Wifi, Network, MoreVertical, Activity, Globe, ChevronDown, ChevronRight, Loader2 } from 'lucide-react';
import { nmapScanServices, nmapScanPorts } from '../../hooks/useBackend';
import type { NetworkDevice, NetworkInfo, NmapResult } from '../../types';

interface Props {
  networkInfo: NetworkInfo | null;
  devices: NetworkDevice[];
}

const DevicesPanel = ({ networkInfo, devices }: Props) => {
  const [scanResults, setScanResults] = useState<Record<string, NmapResult>>({});
  const [scanErrors, setScanErrors] = useState<Record<string, string>>({});
  const [scanning, setScanning] = useState<string | null>(null);
  const [scanStartTime, setScanStartTime] = useState<number | null>(null);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [activeMenu, setActiveMenu] = useState<string | null>(null);

  const handleScan = async (ip: string, type: 'service' | 'port') => {
    setScanning(type === 'service' ? `s:${ip}` : `p:${ip}`);
    setScanStartTime(Date.now());
    setActiveMenu(null);
    try {
      const results = type === 'service' ? await nmapScanServices(ip) : await nmapScanPorts(ip);
      if (results.length > 0) {
        const key = `${ip}-${type}`;
        setScanResults((prev) => ({ ...prev, [key]: results[0] }));
        setScanErrors((prev) => { const n = { ...prev }; delete n[key]; return n; });
        setExpanded(key);
      }
    } catch (e: unknown) {
      const key = `${ip}-${type}`;
      const msg = e instanceof Error ? e.message : String(e);
      setScanErrors((prev) => ({ ...prev, [key]: msg }));
      setExpanded(key);
    } finally {
      setScanning(null);
      setScanStartTime(null);
    }
  };

  const toggleRow = (ip: string) => {
    setExpanded(expanded === ip ? null : ip);
  };

  return (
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
            <span className="net-conn-meta">{networkInfo.ipAddress}</span>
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
                <th style={{ width: 24 }}></th>
                <th>IP Address</th>
                <th>Hostname</th>
                <th>MAC Address</th>
                <th>Vendor</th>
                <th>Device Type</th>
                <th style={{ width: 40 }}></th>
              </tr>
            </thead>
            <tbody>
              {devices.length === 0 ? (
                <tr><td colSpan={7} className="net-empty">No devices found</td></tr>
              ) : devices.map((d) => (
                <DeviceRow
                  key={d.ip}
                  device={d}
                  expanded={expanded === d.ip}
                  hasResults={Object.keys(scanResults).some((k) => k.startsWith(d.ip + '-')) || Object.keys(scanErrors).some((k) => k.startsWith(d.ip + '-'))}
                  scanResults={scanResults}
                  scanErrors={scanErrors}
                  scanning={scanning === `s:${d.ip}` || scanning === `p:${d.ip}`}
                  scanningService={scanning === `s:${d.ip}`}
                  scanningPort={scanning === `p:${d.ip}`}
                  scanStartTime={scanStartTime}
                  activeMenu={activeMenu === d.ip}
                  onToggleMenu={() => setActiveMenu(activeMenu === d.ip ? null : d.ip)}
                  onScan={handleScan}
                  onToggleRow={() => toggleRow(d.ip)}
                />
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};

// ── Single device row with accordion ──

interface DeviceRowProps {
  device: NetworkDevice;
  expanded: boolean;
  hasResults: boolean;
  scanResults: Record<string, NmapResult>;
  scanErrors: Record<string, string>;
  scanning: boolean;
  scanningService: boolean;
  scanningPort: boolean;
  scanStartTime: number | null;
  activeMenu: boolean;
  onToggleMenu: () => void;
  onScan: (ip: string, type: 'service' | 'port') => void;
  onToggleRow: () => void;
}

const DeviceRow = ({ device, expanded, hasResults, scanResults, scanErrors, scanning, scanningService, scanningPort, scanStartTime, activeMenu, onToggleMenu, onScan, onToggleRow }: DeviceRowProps) => {
  const [hovered, setHovered] = useState(false);

  const resultService = scanResults[`${device.ip}-service`] ?? null;
  const resultPort = scanResults[`${device.ip}-port`] ?? null;
  const errorService = scanErrors[`${device.ip}-service`] ?? null;
  const errorPort = scanErrors[`${device.ip}-port`] ?? null;

  return (
    <>
      <tr
        style={{
          borderBottom: expanded ? 'none' : '1px solid #1e2535',
          cursor: hasResults ? 'pointer' : 'default',
        }}
        onMouseEnter={() => setHovered(true)}
        onMouseLeave={() => setHovered(false)}
        onClick={hasResults ? onToggleRow : undefined}
      >
        <td style={{ padding: '8px 4px 8px 12px', width: 24 }}>
          {hasResults && !scanning && (
            <span style={{ color: 'var(--color-muted)', display: 'flex' }}>
              {expanded ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
            </span>
          )}
        </td>
        <td className="net-mono">{device.ip}</td>
        <td>{device.hostname || '—'}</td>
        <td className="net-mono net-muted">{device.macAddress || '—'}</td>
        <td className="net-muted">{device.vendor || '—'}</td>
        <td>
          {device.deviceType
            ? <span className="net-proto-badge">{device.deviceType}</span>
            : '—'}
        </td>
        <td style={{ position: 'relative' }} onClick={(e) => e.stopPropagation()}>
          {(hovered || activeMenu) && !scanning && (
            <button
              onClick={onToggleMenu}
              style={{
                background: activeMenu ? 'var(--color-hover)' : 'transparent',
                border: 'none', borderRadius: 4, cursor: 'pointer',
                padding: '4px 6px', display: 'flex', alignItems: 'center',
                color: 'var(--color-secondary)',
              }}
              title="Actions"
            >
              <MoreVertical size={15} />
            </button>
          )}
          {scanning && <ScanSpinner startTime={scanStartTime} />}
          {activeMenu && !scanning && (
            <div
              style={{
                position: 'absolute', right: 0, top: '100%', zIndex: 20,
                background: 'var(--color-surface)', border: '1px solid var(--color-border)',
                borderRadius: 8, padding: 4, minWidth: 160, boxShadow: '0 8px 24px rgba(0,0,0,0.4)',
              }}
              onClick={onToggleMenu}
            >
              <button
                onClick={(e) => { e.stopPropagation(); onScan(device.ip, 'service'); }}
                style={{
                  display: 'flex', alignItems: 'center', gap: 8, width: '100%',
                  padding: '8px 12px', background: 'none', border: 'none',
                  cursor: 'pointer', color: 'var(--color-primary)', fontSize: 13, borderRadius: 4,
                }}
                onMouseEnter={(e) => (e.currentTarget.style.background = 'var(--color-hover)')}
                onMouseLeave={(e) => (e.currentTarget.style.background = 'none')}
              >
                <Activity size={14} /> Running Services
              </button>
              <button
                onClick={(e) => { e.stopPropagation(); onScan(device.ip, 'port'); }}
                style={{
                  display: 'flex', alignItems: 'center', gap: 8, width: '100%',
                  padding: '8px 12px', background: 'none', border: 'none',
                  cursor: 'pointer', color: 'var(--color-primary)', fontSize: 13, borderRadius: 4,
                }}
                onMouseEnter={(e) => (e.currentTarget.style.background = 'var(--color-hover)')}
                onMouseLeave={(e) => (e.currentTarget.style.background = 'none')}
              >
                <Globe size={14} /> Open Ports
              </button>
            </div>
          )}
        </td>
      </tr>

      {/* Accordion: scan results / progress */}
      {expanded && (hasResults || scanning) && (
        <tr>
          <td colSpan={7} style={{ padding: 0, borderBottom: '1px solid #1e2535' }}>
            <div style={{ padding: '4px 16px 16px' }}>
              {scanningService && <ScanProgressSection label="Running Services" startTime={scanStartTime} />}
              {scanningPort && <ScanProgressSection label="Open Ports" startTime={scanStartTime} />}
              {resultService && <ScanSection label="Running Services" result={resultService} error={null} />}
              {errorService && !scanningService && <ScanSection label="Running Services" result={null} error={errorService} />}
              {resultPort && <ScanSection label="Open Ports" result={resultPort} error={null} />}
              {errorPort && !scanningPort && <ScanSection label="Open Ports" result={null} error={errorPort} />}
              {!resultService && !resultPort && !errorService && !errorPort && !scanning && (
                <div style={{ fontSize: 13, color: 'var(--color-muted)', padding: 8 }}>
                  No scan data available. Use the actions menu to run a scan.
                </div>
              )}
            </div>
          </td>
        </tr>
      )}
    </>
  );
};

// ── Spinner with elapsed time ──

const ScanSpinner = ({ startTime }: { startTime: number | null }) => {
  const [elapsed, setElapsed] = useState(0);

  useEffect(() => {
    if (!startTime) return;
    const id = setInterval(() => setElapsed(Math.floor((Date.now() - startTime) / 1000)), 200);
    return () => clearInterval(id);
  }, [startTime]);

  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4, fontSize: 11, color: 'var(--color-muted)' }}>
      <Loader2 size={13} style={{ animation: 'spin 1s linear infinite' }} />
      {elapsed}s
    </span>
  );
};

const ScanProgressSection = ({ label, startTime }: { label: string; startTime: number | null }) => {
  const [elapsed, setElapsed] = useState(0);

  useEffect(() => {
    if (!startTime) return;
    const id = setInterval(() => setElapsed(Math.floor((Date.now() - startTime) / 1000)), 200);
    return () => clearInterval(id);
  }, [startTime]);

  return (
    <div style={{ marginTop: 8 }}>
      <div style={{
        display: 'flex', alignItems: 'center', gap: 6,
        fontSize: 12, fontWeight: 600, color: 'var(--color-secondary)',
        textTransform: 'uppercase', letterSpacing: '0.06em', marginBottom: 8,
      }}>
        <Loader2 size={13} style={{ animation: 'spin 1s linear infinite' }} />
        {label}
      </div>
      <div style={{
        padding: '10px 14px', background: 'var(--color-surface-2)',
        borderRadius: 6, display: 'flex', alignItems: 'center', gap: 10,
      }}>
        <div style={{
          width: 16, height: 16, borderRadius: '50%',
          border: '2px solid var(--color-border)', borderTopColor: '#6366f1',
          animation: 'spin 0.8s linear infinite', flexShrink: 0,
        }} />
        <span style={{ fontSize: 13, color: 'var(--color-secondary)' }}>
          Scanning {label.toLowerCase()} on target…
        </span>
        <span style={{ fontSize: 12, color: 'var(--color-muted)', marginLeft: 'auto', fontFamily: 'var(--font-mono)' }}>
          {elapsed}s
        </span>
      </div>
    </div>
  );
};

// ── Scan results section ──

const ScanSection = ({ label, result, error }: { label: string; result: NmapResult | null; error: string | null }) => {
  const [collapsed, setCollapsed] = useState(false);

  return (
    <div style={{ marginTop: 8 }}>
      <div
        onClick={() => setCollapsed(!collapsed)}
        style={{
          display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer',
          fontSize: 12, fontWeight: 600, color: 'var(--color-secondary)',
          textTransform: 'uppercase', letterSpacing: '0.06em', marginBottom: 8,
        }}
      >
        {collapsed ? <ChevronRight size={13} /> : <ChevronDown size={13} />}
        {label}
        {result && <span style={{ color: 'var(--color-muted)', fontWeight: 400, marginLeft: 4 }}>({result.ports.length} ports)</span>}
      </div>
      {!collapsed && (
        <>
          {error && (
            <div style={{ padding: '6px 10px', background: '#3b1f1f', borderRadius: 6, color: '#ef4444', fontSize: 12 }}>
              {error}
            </div>
          )}
          {result && result.ports.length === 0 && (
            <div style={{ padding: '6px 10px', color: 'var(--color-muted)', fontSize: 12 }}>
              No open ports found
            </div>
          )}
          {result && result.ports.length > 0 && (
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
              <thead>
                <tr style={{ color: 'var(--color-muted)' }}>
                  <th style={{ textAlign: 'left', padding: '4px 8px' }}>Port</th>
                  <th style={{ textAlign: 'left', padding: '4px 8px' }}>Proto</th>
                  <th style={{ textAlign: 'left', padding: '4px 8px' }}>State</th>
                  <th style={{ textAlign: 'left', padding: '4px 8px' }}>Service</th>
                  <th style={{ textAlign: 'left', padding: '4px 8px' }}>Version</th>
                </tr>
              </thead>
              <tbody>
                {result.ports.map((p, i) => (
                  <tr key={i} style={{ borderBottom: '1px solid #1e2535' }}>
                    <td style={{ padding: '4px 8px', fontFamily: 'var(--font-mono)', color: 'var(--color-primary)' }}>{p.port}</td>
                    <td style={{ padding: '4px 8px', color: 'var(--color-secondary)' }}>{p.protocol}</td>
                    <td style={{ padding: '4px 8px' }}>
                      <span style={{
                        padding: '1px 5px', borderRadius: 3, fontSize: 10,
                        background: '#1a2e1a', color: '#22c55e',
                        border: '1px solid #22c55e',
                      }}>
                        {p.state}
                      </span>
                    </td>
                    <td style={{ padding: '4px 8px', color: 'var(--color-primary)' }}>{p.service || '—'}</td>
                    <td style={{ padding: '4px 8px', color: 'var(--color-muted)' }}>{p.version || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
    </div>
  );
};

export default DevicesPanel;
