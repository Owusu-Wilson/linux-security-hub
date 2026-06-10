import { useState, useEffect } from 'react';
import {
  Activity, ArrowDown, ArrowUp, AlertTriangle,
} from 'lucide-react';
import { getLiveNetworkUsage, resetNetworkUsage, getNetworkUsage } from '../../hooks/useBackend';
import type { NetworkUsageStats, NetworkInterfaceStats } from '../../types';
import { formatBytes, maxBytes, type UsagePeriod } from './networkUtils';

interface Props {
  usageStats: NetworkUsageStats | null;
  onStatsChange: (stats: NetworkUsageStats | null) => void;
}

const UsagePanel = ({ usageStats, onStatsChange }: Props) => {
  const [period, setPeriod] = useState<UsagePeriod>('day');
  const [liveUsage, setLiveUsage] = useState<NetworkInterfaceStats[]>([]);

  useEffect(() => {
    let mounted = true;
    const poll = async () => {
      try {
        const stats = await getLiveNetworkUsage();
        if (mounted) setLiveUsage(stats);
      } catch { /* ignore */ }
    };
    poll();
    const id = setInterval(poll, 2000);
    return () => { mounted = false; clearInterval(id); };
  }, []);

  const handleReset = async () => {
    try {
      await resetNetworkUsage();
      const usage = await getNetworkUsage();
      onStatsChange(usage);
    } catch { /* ignore */ }
  };

  const usageData = usageStats
    ? (period === 'day' ? usageStats.daily
      : period === 'week' ? usageStats.weekly
      : usageStats.monthly)
    : [];
  const maxVal = maxBytes(usageData);

  const totals = usageStats && (() => {
    const received = period === 'day' ? usageStats.dailyTotalReceived
      : period === 'week' ? usageStats.weeklyTotalReceived
      : usageStats.monthlyTotalReceived;
    const sent = period === 'day' ? usageStats.dailyTotalSent
      : period === 'week' ? usageStats.weeklyTotalSent
      : usageStats.monthlyTotalSent;
    return { received, sent, total: sent + received };
  })();

  return (
    <section className="net-section">
      <div className="net-usage-header">
        <h2 className="net-section-title">Data Usage</h2>
        {totals && (
          <div className="net-usage-totals">
            <div className="net-usage-total-item">
              <span className="net-usage-total-label">Downloaded</span>
              <span className="net-usage-total-value" style={{ color: 'var(--color-safe)' }}>
                {formatBytes(totals.received)}
              </span>
            </div>
            <div className="net-usage-total-item">
              <span className="net-usage-total-label">Uploaded</span>
              <span className="net-usage-total-value" style={{ color: '#818cf8' }}>
                {formatBytes(totals.sent)}
              </span>
            </div>
            <div className="net-usage-total-item">
              <span className="net-usage-total-label">Total</span>
              <span className="net-usage-total-value">{formatBytes(totals.total)}</span>
            </div>
          </div>
        )}
      </div>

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
            className={`net-usage-period-btn${period === p ? ' net-usage-period-btn--active' : ''}`}
            onClick={() => setPeriod(p)}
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
                    <div className="net-usage-bar net-usage-bar--recv" style={{ height: `${Math.max(recvHeight, 2)}%` }} />
                    <div className="net-usage-bar net-usage-bar--sent" style={{ height: `${Math.max(sentHeight, 2)}%` }} />
                  </div>
                  <span className="net-usage-bar-label">{item.label}</span>
                </div>
              );
            })}
          </div>
        </div>
      )}

      <div className="net-usage-reset-area">
        <button className="net-usage-reset-btn" onClick={handleReset}>
          <AlertTriangle size={14} />
          Reset Usage Data
        </button>
      </div>
    </section>
  );
};

export default UsagePanel;
