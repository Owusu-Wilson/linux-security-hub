import { useState, useEffect, useCallback } from 'react';
import { listen } from '@tauri-apps/api/event';
import { getAlerts, acknowledgeAlert } from '../hooks/useBackend';
import type { Alert } from '../types';

const AlertsPage = () => {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(false);
  const [hasMore, setHasMore] = useState(true);

  const loadAlerts = useCallback(async (p: number) => {
    setLoading(true);
    try {
      const data = await getAlerts(p);
      setAlerts((prev) => p === 1 ? data : [...prev, ...data]);
      setHasMore(data.length === 50);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAlerts(1);
    const unsub = listen<Alert>('new_alert', (e) => {
      setAlerts((prev) => [e.payload, ...prev]);
    });
    return () => { unsub.then((f) => f()); };
  }, [loadAlerts]);

  const handleAcknowledge = async (id: string) => {
    try {
      await acknowledgeAlert(id);
      setAlerts((prev) => prev.map((a) => a.id === id ? { ...a, acknowledged: true } : a));
    } catch (e) {
      console.error(e);
    }
  };

  const loadMore = () => {
    const next = page + 1;
    setPage(next);
    loadAlerts(next);
  };

  const high = alerts.filter((a) => a.severity === 'High');
  const medium = alerts.filter((a) => a.severity === 'Medium');
  const info = alerts.filter((a) => a.severity === 'Info');

  return (
    <div style={{ padding: '24px', color: '#e2e8f0' }}>
      <h2 style={{ margin: '0 0 24px', fontSize: '20px', fontWeight: 600 }}>Alerts</h2>

      {loading && alerts.length === 0 && (
        <div style={{ color: '#94a3b8', fontSize: '14px' }}>Loading alerts…</div>
      )}

      <AlertGroup title="High" color="#ef4444" alerts={high} onAck={handleAcknowledge} />
      <AlertGroup title="Medium" color="#f97316" alerts={medium} onAck={handleAcknowledge} />
      <AlertGroup title="Info" color="#6366f1" alerts={info} onAck={handleAcknowledge} />

      {alerts.length === 0 && !loading && (
        <div style={{ padding: '16px', background: '#1a2e1a', border: '1px solid #22c55e', borderRadius: '6px', color: '#22c55e', fontSize: '14px' }}>
          No alerts.
        </div>
      )}

      {hasMore && (
        <button
          onClick={loadMore}
          disabled={loading}
          style={{
            marginTop: '16px', padding: '8px 20px', background: '#1e2535',
            border: '1px solid #2d3748', borderRadius: '6px', color: '#94a3b8',
            cursor: loading ? 'not-allowed' : 'pointer', fontSize: '13px',
          }}
        >
          {loading ? 'Loading…' : 'Load more'}
        </button>
      )}
    </div>
  );
};

const AlertGroup = ({
  title, color, alerts, onAck,
}: {
  title: string;
  color: string;
  alerts: Alert[];
  onAck: (id: string) => void;
}) => {
  if (alerts.length === 0) return null;
  return (
    <div style={{ marginBottom: '24px' }}>
      <div style={{ fontSize: '13px', fontWeight: 600, color, marginBottom: '8px', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
        {title} ({alerts.length})
      </div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
        {alerts.map((a) => (
          <div
            key={a.id}
            style={{
              padding: '12px 16px',
              background: a.acknowledged ? '#1a1f2e' : '#1e2535',
              border: `1px solid ${a.acknowledged ? '#2d3748' : color + '44'}`,
              borderRadius: '8px',
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'flex-start',
              gap: '12px',
              opacity: a.acknowledged ? 0.6 : 1,
            }}
          >
            <div style={{ flex: 1 }}>
              <div style={{ fontSize: '13px', marginBottom: '4px' }}>{a.description}</div>
              <div style={{ fontSize: '11px', color: '#64748b' }}>
                {a.sourceModule} · {new Date(a.timestamp).toLocaleString()}
              </div>
            </div>
            {!a.acknowledged && (
              <button
                onClick={() => onAck(a.id)}
                style={{
                  padding: '4px 12px', background: 'transparent',
                  border: `1px solid ${color}`, borderRadius: '4px',
                  color, cursor: 'pointer', fontSize: '11px', fontWeight: 600,
                  whiteSpace: 'nowrap',
                }}
              >
                Acknowledge
              </button>
            )}
            {a.acknowledged && (
              <span style={{ fontSize: '11px', color: '#4b5563', whiteSpace: 'nowrap' }}>acknowledged</span>
            )}
          </div>
        ))}
      </div>
    </div>
  );
};

export default AlertsPage;
