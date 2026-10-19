import { useCallback, useState } from 'react';
import {
  Shield, Network, FileSearch, Cpu, KeyRound, Activity,
  Monitor, HardDrive,
} from 'lucide-react';
import { getDashboardStatus, getSystemInfo } from '../hooks/useBackend';
import { usePolling } from '../hooks/usePolling';
import { useSecurityStore } from '../store/useSecurityStore';
import { usePrivilegedAvailable } from '../hooks/usePrivilegedAvailable';
import { useNavigate } from 'react-router-dom';
import ShieldIndicator from '../components/ShieldIndicator';
import type { SystemInfo } from '../types';

const MODULES = [
  { name: 'File Shield', icon: FileSearch, path: '/files', description: 'Scans any file added to or opened on your PC', color: '#22c55e' },
  { name: 'Behavior Shield', icon: Cpu, path: '/services', description: 'Warns you if any application behaves suspiciously', color: '#6366f1' },
  { name: 'Web Shield', icon: Network, path: '/network', description: 'Blocks web attacks & unsafe downloads', color: '#f97316' },
  { name: 'Mail Shield', icon: KeyRound, path: '/vpn', description: 'Blocks dangerous email attachments', color: '#ec4899' },
];

function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / 1024 ** i).toFixed(1)} ${units[i]}`;
}

const Dashboard = () => {
  const { dashboardStatus, setDashboardStatus, setError, clearError } = useSecurityStore();
  const privilegedAvailable = usePrivilegedAvailable();
  const navigate = useNavigate();
  const [systemInfo, setSystemInfo] = useState<SystemInfo | null>(null);

  const fetchStatus = useCallback(async () => {
    try {
      const [status, info] = await Promise.all([
        getDashboardStatus(),
        getSystemInfo(),
      ]);
      setDashboardStatus(status);
      setSystemInfo(info);
      clearError('dashboard');
    } catch (err) {
      setError('dashboard', String(err));
    }
  }, [setDashboardStatus, setError, clearError]);

  usePolling(fetchStatus, 30_000);

  const score = dashboardStatus?.securityScore ?? 0;
  const isProtected = score >= 50;

  return (
    <div className="dashboard-page" style={{ padding: '24px' }}>
      {/* ── Hero Banner (Avast-style status panel) ── */}
      <div className={`dashboard-hero ${isProtected ? 'dashboard-hero--safe' : 'dashboard-hero--danger'}`}>
        <div className="dashboard-hero-glow" />
        <div className="dashboard-hero-shine" />

        <div className="dashboard-hero-body">
          <div className="dashboard-hero-shield">
            <ShieldIndicator score={score} />
          </div>

          <div className="dashboard-hero-content">
            <div className="dashboard-hero-top">
              <h1 className="dashboard-hero-title">
                Your system is{' '}
                <span className={isProtected ? 'text-[#22c55e]' : 'text-[#ef4444]'}>
                  {isProtected ? 'protected' : 'at risk'}
                </span>
              </h1>
              <div className={`dashboard-hero-score ${isProtected ? 'dashboard-hero-score--safe' : 'dashboard-hero-score--danger'}`}>
                Score: {score}/100
              </div>
            </div>
            <p className="dashboard-hero-subtitle">
              {isProtected
                ? 'All security modules are operating normally'
                : 'Some security measures need your attention'}
            </p>
            <div className="dashboard-hero-actions">
              <button className="dashboard-scan-btn">
                <Activity size={15} />
                RUN SMART SCAN
              </button>
              <span className="dashboard-hero-lastscan">Last scan: Today, 14:30</span>
            </div>
          </div>
        </div>
      </div>

      {/* ── Info Cards Grid ── */}
      <div className="dashboard-info-grid">

        {/* Device / PC Info */}
        <div className="dashboard-card">
          <div className="dashboard-card-header">
            <Monitor size={15} />
            <span>Protected PC</span>
          </div>
          <div className="dashboard-card-body">
            <div className="dashboard-info-row">
              <div className="dashboard-info-icon" style={{ background: 'rgba(34,197,94,0.12)' }}>
                <Monitor size={17} className="text-[#22c55e]" />
              </div>
              <div>
                <p className="dashboard-info-value">{systemInfo?.hostname || '\u00A0'}</p>
                <p className="dashboard-info-label">Device name</p>
              </div>
            </div>
            <div className="dashboard-ram-row">
              <div className="dashboard-info-icon" style={{ background: 'rgba(99,102,241,0.12)' }}>
                <Cpu size={17} className="text-[#6366f1]" />
              </div>
              <div className="flex-1 min-w-0">
                <div className="dashboard-ram-header">
                  <span className="dashboard-info-label">RAM</span>
                  <span className="dashboard-info-value" style={{ fontSize: 12 }}>
                    {systemInfo ? `${formatBytes(systemInfo.ramUsedBytes)} / ${formatBytes(systemInfo.ramTotalBytes)}` : '\u00A0'}
                  </span>
                </div>
                <div className="dashboard-bar-track">
                  {systemInfo && (
                    <div
                      className="dashboard-bar-fill"
                      style={{
                        width: `${Math.min((systemInfo.ramUsedBytes / systemInfo.ramTotalBytes) * 100, 100)}%`,
                        background: 'linear-gradient(90deg, #6366f1, #818cf8)',
                      }}
                    />
                  )}
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Storage */}
        <div className="dashboard-card">
          <div className="dashboard-card-header">
            <HardDrive size={15} />
            <span>Storage</span>
          </div>
          <div className="dashboard-card-body">
            {systemInfo?.drives && systemInfo.drives.length > 0 ? (
              systemInfo.drives.slice(0, 3).map((drive, i) => {
                const pct = Math.min(drive.usagePercent, 100);
                const barColor = pct > 90
                  ? 'linear-gradient(90deg, #ef4444, #f87171)'
                  : pct > 70
                    ? 'linear-gradient(90deg, #f97316, #fb923c)'
                    : 'linear-gradient(90deg, #22c55e, #4ade80)';
                return (
                  <div key={i} className="dashboard-drive-row">
                    <div className="dashboard-drive-header">
                      <span className="dashboard-drive-label">{drive.mountPoint}</span>
                      <span className="dashboard-drive-size">
                        {formatBytes(drive.usedBytes)} / {formatBytes(drive.totalBytes)}
                      </span>
                    </div>
                    <div className="dashboard-bar-track" style={{ height: 7 }}>
                      <div
                        className="dashboard-bar-fill"
                        style={{ width: `${pct}%`, background: barColor }}
                      />
                    </div>
                  </div>
                );
              })
            ) : (
              <div className="dashboard-empty">Loading drive information...</div>
            )}
          </div>
        </div>

        {/* Security Status */}
        <div className="dashboard-card">
          <div className="dashboard-card-header">
            <Shield size={15} />
            <span>Security Status</span>
          </div>
          <div className="dashboard-card-body" style={{ gap: 0 }}>
            {(() => {
              const firewallKnown = dashboardStatus?.firewallStatusKnown ?? false;
              const stats = [
                {
                  label: 'Firewall',
                  state: !firewallKnown ? 'unknown' : dashboardStatus?.firewallEnabled ? 'ok' : 'bad',
                  value: !firewallKnown ? 'Status unavailable' : dashboardStatus?.firewallEnabled ? 'Active' : 'Inactive',
                },
                {
                  label: 'VPN',
                  state: !privilegedAvailable ? 'unknown' : dashboardStatus?.vpnConnected ? 'ok' : 'bad',
                  value: !privilegedAvailable ? 'Status unavailable' : dashboardStatus?.vpnConnected ? 'Connected' : 'Disconnected',
                },
                { label: 'Devices', state: 'ok', value: String(dashboardStatus?.activeDeviceCount ?? 0) },
                { label: 'Alerts', state: (dashboardStatus?.highAlertCount ?? 0) === 0 ? 'ok' : 'bad', value: String(dashboardStatus?.highAlertCount ?? 0) },
              ];
              return stats.map((stat, i) => (
                <div key={i} className="dashboard-status-row">
                  <div className="dashboard-status-left">
                    <div className={`dashboard-status-dot dashboard-status-dot--${stat.state}`} />
                    <span className="dashboard-status-label">{stat.label}</span>
                  </div>
                  <span className={`dashboard-status-value dashboard-status-value--${stat.state}`}>
                    {stat.value}
                  </span>
                </div>
              ));
            })()}
          </div>
        </div>
      </div>

      {/* ── Security Modules ── */}
      <div>
        <h2 className="dashboard-section-title">Security Modules</h2>
        <div className="dashboard-modules-grid">
          {MODULES.map((mod, idx) => (
            <div
              key={idx}
              className="dashboard-module-card"
              onClick={() => navigate(mod.path)}
            >
              <div className="dashboard-module-top">
                <div className="dashboard-module-icon" style={{ background: `${mod.color}15` }}>
                  <mod.icon size={22} style={{ color: mod.color }} />
                </div>
                <div className="dashboard-module-toggle">
                  <span className="dashboard-module-toggle-label">On</span>
                  <div className="dashboard-module-toggle-track">
                    <div className="dashboard-module-toggle-thumb" />
                  </div>
                </div>
              </div>
              <h3 className="dashboard-module-name">{mod.name}</h3>
              <p className="dashboard-module-desc">{mod.description}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};

export default Dashboard;
