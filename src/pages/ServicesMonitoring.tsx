import { useState, useEffect } from 'react';
import { getServices, getProcesses, setServiceStartup } from '../hooks/useBackend';
import type { ServiceInfo, ProcessInfo } from '../types';

type Tab = 'services' | 'processes';

const ServicesMonitoring = () => {
  const [activeTab, setActiveTab] = useState<Tab>('services');

  const [services, setServices] = useState<ServiceInfo[]>([]);
  const [servicesLoading, setServicesLoading] = useState(false);
  const [servicesError, setServicesError] = useState<string | null>(null);

  const [processes, setProcesses] = useState<ProcessInfo[]>([]);
  const [processesLoading, setProcessesLoading] = useState(false);
  const [processesError, setProcessesError] = useState<string | null>(null);

  useEffect(() => {
    if (activeTab === 'services') loadServices();
    if (activeTab === 'processes') loadProcesses();
  }, [activeTab]);

  const loadServices = async () => {
    setServicesLoading(true);
    setServicesError(null);
    try {
      setServices(await getServices());
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      setServicesError(msg.includes('tool_unavailable') ? 'systemctl is not available.' : msg);
    } finally {
      setServicesLoading(false);
    }
  };

  const loadProcesses = async () => {
    setProcessesLoading(true);
    setProcessesError(null);
    try {
      setProcesses(await getProcesses());
    } catch (e: unknown) {
      setProcessesError(e instanceof Error ? e.message : String(e));
    } finally {
      setProcessesLoading(false);
    }
  };

  const handleToggleStartup = async (name: string, currentEnabled: boolean) => {
    try {
      await setServiceStartup(name, !currentEnabled);
      setServices((prev) =>
        prev.map((s) => s.name === name ? { ...s, enabledAtStartup: !currentEnabled } : s)
      );
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      alert(msg.includes('permission_denied') ? 'Permission denied. Run as root to change service startup.' : msg);
    }
  };

  const tabs: { id: Tab; label: string }[] = [
    { id: 'services', label: 'Services' },
    { id: 'processes', label: 'Processes' },
  ];

  return (
    <div style={{ padding: '24px', color: '#e2e8f0' }}>
      <h2 style={{ margin: '0 0 20px', fontSize: '20px', fontWeight: 600 }}>Services & Processes</h2>

      <div style={{ display: 'flex', gap: '4px', marginBottom: '24px', borderBottom: '1px solid #2d3748' }}>
        {tabs.map((t) => (
          <button
            key={t.id}
            onClick={() => setActiveTab(t.id)}
            style={{
              padding: '8px 20px',
              background: 'none',
              border: 'none',
              borderBottom: activeTab === t.id ? '2px solid #6366f1' : '2px solid transparent',
              color: activeTab === t.id ? '#6366f1' : '#94a3b8',
              cursor: 'pointer',
              fontSize: '14px',
              fontWeight: activeTab === t.id ? 600 : 400,
              marginBottom: '-1px',
            }}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* Services Tab */}
      {activeTab === 'services' && (
        <div>
          {servicesLoading && <div style={{ color: '#94a3b8', fontSize: '14px' }}>Loading services…</div>}
          {servicesError && <ErrorBox msg={servicesError} />}
          {!servicesLoading && !servicesError && (
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
              <thead>
                <tr style={{ borderBottom: '1px solid #2d3748', color: '#94a3b8' }}>
                  <th style={{ textAlign: 'left', padding: '8px 12px' }}>Name</th>
                  <th style={{ textAlign: 'left', padding: '8px 12px' }}>Description</th>
                  <th style={{ textAlign: 'left', padding: '8px 12px' }}>State</th>
                  <th style={{ textAlign: 'left', padding: '8px 12px' }}>Startup</th>
                </tr>
              </thead>
              <tbody>
                {services.map((s) => (
                  <tr key={s.name} style={{ borderBottom: '1px solid #1e2535' }}>
                    <td style={{ padding: '8px 12px', fontFamily: 'monospace', fontSize: '12px' }}>{s.name}</td>
                    <td style={{ padding: '8px 12px', color: '#94a3b8', maxWidth: '300px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{s.description}</td>
                    <td style={{ padding: '8px 12px' }}>
                      <StateBadge active={s.activeState} sub={s.subState} />
                    </td>
                    <td style={{ padding: '8px 12px' }}>
                      <Toggle
                        enabled={s.enabledAtStartup}
                        onChange={() => handleToggleStartup(s.name, s.enabledAtStartup)}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {/* Processes Tab */}
      {activeTab === 'processes' && (
        <div>
          {processesLoading && <div style={{ color: '#94a3b8', fontSize: '14px' }}>Loading processes…</div>}
          {processesError && <ErrorBox msg={processesError} />}
          {!processesLoading && !processesError && (
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
              <thead>
                <tr style={{ borderBottom: '1px solid #2d3748', color: '#94a3b8' }}>
                  <th style={{ textAlign: 'left', padding: '8px 12px' }}>PID</th>
                  <th style={{ textAlign: 'left', padding: '8px 12px' }}>Name</th>
                  <th style={{ textAlign: 'left', padding: '8px 12px' }}>CPU%</th>
                  <th style={{ textAlign: 'left', padding: '8px 12px' }}>Memory</th>
                  <th style={{ textAlign: 'left', padding: '8px 12px' }}>Command</th>
                </tr>
              </thead>
              <tbody>
                {processes.map((p) => (
                  <tr
                    key={p.pid}
                    style={{
                      borderBottom: '1px solid #1e2535',
                      background: p.suspicious ? 'rgba(239,68,68,0.05)' : 'transparent',
                    }}
                  >
                    <td style={{ padding: '8px 12px', color: '#94a3b8', fontFamily: 'monospace' }}>{p.pid}</td>
                    <td style={{ padding: '8px 12px', fontFamily: 'monospace' }}>
                      {p.name}
                      {p.suspicious && (
                        <span style={{ marginLeft: '6px', padding: '1px 6px', background: '#3b1f1f', border: '1px solid #ef4444', borderRadius: '4px', fontSize: '10px', color: '#ef4444', fontFamily: 'sans-serif' }}>
                          suspicious
                        </span>
                      )}
                    </td>
                    <td style={{ padding: '8px 12px', color: p.cpuPercent > 50 ? '#f97316' : '#e2e8f0' }}>
                      {p.cpuPercent.toFixed(1)}%
                    </td>
                    <td style={{ padding: '8px 12px', color: '#94a3b8' }}>{formatBytes(p.memoryRss)}</td>
                    <td style={{ padding: '8px 12px', fontFamily: 'monospace', fontSize: '11px', color: '#64748b', maxWidth: '260px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {p.cmdline || '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
    </div>
  );
};

const ErrorBox = ({ msg }: { msg: string }) => (
  <div style={{ padding: '10px 14px', background: '#3b1f1f', border: '1px solid #ef4444', borderRadius: '6px', color: '#ef4444', fontSize: '13px', marginBottom: '12px' }}>
    {msg}
  </div>
);

const StateBadge = ({ active, sub }: { active: string; sub: string }) => {
  const isRunning = active === 'active' && sub === 'running';
  const color = isRunning ? '#22c55e' : active === 'failed' ? '#ef4444' : '#94a3b8';
  const bg = isRunning ? '#1a2e1a' : active === 'failed' ? '#3b1f1f' : '#1e2535';
  return (
    <span style={{ padding: '2px 8px', background: bg, border: `1px solid ${color}`, borderRadius: '4px', fontSize: '11px', color }}>
      {active}/{sub}
    </span>
  );
};

const Toggle = ({ enabled, onChange }: { enabled: boolean; onChange: () => void }) => (
  <button
    onClick={onChange}
    style={{
      width: '36px',
      height: '20px',
      borderRadius: '10px',
      background: enabled ? '#6366f1' : '#374151',
      border: 'none',
      cursor: 'pointer',
      position: 'relative',
      transition: 'background 0.2s',
    }}
  >
    <span
      style={{
        position: 'absolute',
        top: '3px',
        left: enabled ? '18px' : '3px',
        width: '14px',
        height: '14px',
        borderRadius: '50%',
        background: '#fff',
        transition: 'left 0.2s',
      }}
    />
  </button>
);

function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export default ServicesMonitoring;
