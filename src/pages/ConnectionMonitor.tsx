import { useState, useEffect, useCallback, useRef } from 'react';
import { listen } from '@tauri-apps/api/event';
import { getAlerts, acknowledgeAlert } from '../hooks/useBackend';
import { usePrivilegedAvailable } from '../hooks/usePrivilegedAvailable';
import type { Alert } from '../types';

type ConnectionAlert = Alert & { acknowledged: boolean };

const ConnectionMonitor = () => {
  const privilegedAvailable = usePrivilegedAvailable();
  const [events, setEvents] = useState<ConnectionAlert[]>([]);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(false);
  const [hasMore, setHasMore] = useState(true);
  const [activeFilter, setActiveFilter] = useState<string | null>(null);
  const containerRef = useRef<HTMLDivElement>(null);

  const loadEvents = useCallback(async (p: number) => {
    setLoading(true);
    try {
      const data = await getAlerts(p);
      const connAlerts = data.filter((a) => a.sourceModule === 'connection_monitor');
      setEvents((prev) => p === 1 ? connAlerts : [...prev, ...connAlerts]);
      setHasMore(data.length === 50);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadEvents(1);
    const unsub = listen<Alert>('new_alert', (e) => {
      if (e.payload.sourceModule === 'connection_monitor') {
        setEvents((prev) => [e.payload, ...prev]);
      }
    });
    return () => { unsub.then((f) => f()); };
  }, [loadEvents]);

  const handleAcknowledge = async (id: string) => {
    try {
      await acknowledgeAlert(id);
      setEvents((prev) => prev.map((a) => a.id === id ? { ...a, acknowledged: true } : a));
    } catch (e) {
      console.error(e);
    }
  };

  const loadMore = () => {
    const next = page + 1;
    setPage(next);
    loadEvents(next);
  };

  const filters = [
    { id: null, label: 'All' },
    { id: 'High', label: 'High' },
    { id: 'Medium', label: 'Medium' },
    { id: 'Info', label: 'Info' },
  ];

  const filtered = activeFilter
    ? events.filter((e) => e.severity === activeFilter)
    : events;

  const severityColor = (s: string) => {
    switch (s) {
      case 'High': return '#ef4444';
      case 'Medium': return '#f97316';
      case 'Info': return '#6366f1';
      default: return '#94a3b8';
    }
  };

  const severityLabel = (s: string) => {
    switch (s) {
      case 'High': return 'Port Scan / Brute Force';
      case 'Medium': return 'SSH Connection';
      default: return 'Info';
    }
  };

  return (
    <div style={{ padding: '24px', color: '#e2e8f0' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '24px' }}>
        <div>
          <h2 style={{ margin: '0 0 4px', fontSize: '20px', fontWeight: 600 }}>Connection Monitor</h2>
          <p style={{ margin: 0, fontSize: '13px', color: '#94a3b8' }}>
            Monitors SSH connections, brute-force attempts, and port scans in real time
          </p>
        </div>
        <div style={{
          display: 'flex', gap: '8px', padding: '6px 12px',
          background: '#1a1f2e', borderRadius: '8px', border: '1px solid #2d3748',
          alignItems: 'center', fontSize: '12px', color: privilegedAvailable ? '#22c55e' : '#f59e0b',
        }}>
          <span style={{ width: 8, height: 8, borderRadius: '50%', background: privilegedAvailable ? '#22c55e' : '#f59e0b', display: 'inline-block' }} />
          {privilegedAvailable ? 'Monitoring Active' : 'Monitoring Unavailable'}
        </div>
      </div>

      {/* Filter tabs */}
      <div style={{ display: 'flex', gap: '4px', marginBottom: '16px' }}>
        {filters.map((f) => (
          <button
            key={f.id ?? 'all'}
            onClick={() => setActiveFilter(f.id)}
            style={{
              padding: '6px 14px', borderRadius: '6px', fontSize: '12px', fontWeight: 600,
              border: 'none', cursor: 'pointer', transition: 'all 0.15s',
              background: activeFilter === f.id ? '#293244' : 'transparent',
              color: activeFilter === f.id ? '#e2e8f0' : '#94a3b8',
            }}
          >
            {f.label}
          </button>
        ))}
      </div>

      {loading && events.length === 0 && (
        <div style={{ color: '#94a3b8', fontSize: '14px' }}>Loading events…</div>
      )}

      <div ref={containerRef} style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
        {filtered.map((event) => (
          <div
            key={event.id}
            style={{
              padding: '12px 16px',
              background: event.acknowledged ? '#1a1f2e' : '#1e2535',
              border: `1px solid ${event.acknowledged ? '#2d3748' : severityColor(event.severity) + '44'}`,
              borderLeft: `3px solid ${severityColor(event.severity)}`,
              borderRadius: '8px',
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'flex-start',
              gap: '12px',
              opacity: event.acknowledged ? 0.6 : 1,
            }}
          >
            <div style={{ flex: 1 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '4px' }}>
                <span style={{
                  fontSize: '10px', fontWeight: 700, textTransform: 'uppercase',
                  letterSpacing: '0.05em', color: severityColor(event.severity),
                  padding: '2px 6px', borderRadius: '4px',
                  background: severityColor(event.severity) + '22',
                }}>
                  {event.severity}
                </span>
                <span style={{ fontSize: '11px', color: '#64748b' }}>
                  {severityLabel(event.severity)}
                </span>
              </div>
              <div style={{ fontSize: '13px', marginBottom: '4px' }}>{event.description}</div>
              <div style={{ fontSize: '11px', color: '#64748b' }}>
                {new Date(event.timestamp).toLocaleString()}
              </div>
            </div>
            {!event.acknowledged && (
              <button
                onClick={() => handleAcknowledge(event.id)}
                style={{
                  padding: '4px 12px', background: 'transparent',
                  border: `1px solid ${severityColor(event.severity)}`,
                  borderRadius: '4px', color: severityColor(event.severity),
                  cursor: 'pointer', fontSize: '11px', fontWeight: 600,
                  whiteSpace: 'nowrap', flexShrink: 0,
                }}
              >
                Acknowledge
              </button>
            )}
          </div>
        ))}
      </div>

      {filtered.length === 0 && !loading && (
        <div style={{
          padding: '24px', textAlign: 'center',
          background: '#1a2e1a', border: '1px solid #22c55e', borderRadius: '8px',
          color: '#22c55e', fontSize: '14px',
        }}>
          No suspicious connections detected — your system appears secure.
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

export default ConnectionMonitor;
