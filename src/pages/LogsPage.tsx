import { useState, useEffect, useCallback } from 'react';
import { getLogs, exportLogs } from '../hooks/useBackend';
import type { LogRecord, LogFilters } from '../types';

const MODULES = ['', 'network', 'file_security', 'users', 'services', 'vpn', 'alerts', 'dashboard'];

const LogsPage = () => {
  const [logs, setLogs] = useState<LogRecord[]>([]);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(false);
  const [hasMore, setHasMore] = useState(true);
  const [exportPath, setExportPath] = useState('');
  const [exportMsg, setExportMsg] = useState<string | null>(null);

  const [filters, setFilters] = useState<LogFilters>({
    module: undefined,
    from: undefined,
    to: undefined,
    keyword: undefined,
  });

  const loadLogs = useCallback(async (p: number, f: LogFilters) => {
    setLoading(true);
    try {
      const data = await getLogs(p, f);
      setLogs((prev) => p === 1 ? data : [...prev, ...data]);
      setHasMore(data.length === 50);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    setPage(1);
    loadLogs(1, filters);
  }, [filters, loadLogs]);

  const handleFilterChange = (key: keyof LogFilters, value: string) => {
    setFilters((prev) => ({ ...prev, [key]: value || undefined }));
  };

  const loadMore = () => {
    const next = page + 1;
    setPage(next);
    loadLogs(next, filters);
  };

  const handleExport = async () => {
    if (!exportPath.trim()) return;
    setExportMsg(null);
    try {
      const saved = await exportLogs(exportPath.trim(), filters);
      setExportMsg(`Exported to: ${saved}`);
    } catch (e: unknown) {
      setExportMsg(`Error: ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const severityColor = (s: string) =>
    s === 'High' ? '#ef4444' : s === 'Medium' ? '#f97316' : '#6366f1';

  return (
    <div style={{ padding: '24px', color: '#e2e8f0' }}>
      <h2 style={{ margin: '0 0 20px', fontSize: '20px', fontWeight: 600 }}>Logs</h2>

      {/* Filters */}
      <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', marginBottom: '16px' }}>
        <select
          value={filters.module ?? ''}
          onChange={(e) => handleFilterChange('module', e.target.value)}
          style={inputStyle}
        >
          {MODULES.map((m) => (
            <option key={m} value={m}>{m || 'All modules'}</option>
          ))}
        </select>

        <input
          type="date"
          value={filters.from ?? ''}
          onChange={(e) => handleFilterChange('from', e.target.value)}
          style={{ ...inputStyle, width: '140px' }}
          placeholder="From"
        />
        <input
          type="date"
          value={filters.to ?? ''}
          onChange={(e) => handleFilterChange('to', e.target.value)}
          style={{ ...inputStyle, width: '140px' }}
          placeholder="To"
        />
        <input
          value={filters.keyword ?? ''}
          onChange={(e) => handleFilterChange('keyword', e.target.value)}
          placeholder="Search keyword…"
          style={{ ...inputStyle, flex: 1, minWidth: '160px' }}
        />
      </div>

      {/* Log table */}
      {loading && logs.length === 0 ? (
        <div style={{ color: '#94a3b8', fontSize: '14px' }}>Loading logs…</div>
      ) : (
        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
          <thead>
            <tr style={{ borderBottom: '1px solid #2d3748', color: '#94a3b8' }}>
              <th style={{ textAlign: 'left', padding: '8px 12px', width: '80px' }}>Severity</th>
              <th style={{ textAlign: 'left', padding: '8px 12px', width: '120px' }}>Module</th>
              <th style={{ textAlign: 'left', padding: '8px 12px' }}>Description</th>
              <th style={{ textAlign: 'left', padding: '8px 12px', width: '160px' }}>Timestamp</th>
            </tr>
          </thead>
          <tbody>
            {logs.map((r) => (
              <tr key={r.id} style={{ borderBottom: '1px solid #1e2535' }}>
                <td style={{ padding: '7px 12px' }}>
                  <span style={{ color: severityColor(r.severity), fontWeight: 600 }}>{r.severity}</span>
                </td>
                <td style={{ padding: '7px 12px', fontFamily: 'monospace', color: '#94a3b8' }}>{r.sourceModule}</td>
                <td style={{ padding: '7px 12px' }}>{r.description}</td>
                <td style={{ padding: '7px 12px', color: '#64748b', fontFamily: 'monospace' }}>
                  {new Date(r.timestamp).toLocaleString()}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {logs.length === 0 && !loading && (
        <div style={{ color: '#64748b', fontSize: '13px', marginTop: '8px' }}>No log entries found.</div>
      )}

      {hasMore && (
        <button
          onClick={loadMore}
          disabled={loading}
          style={{ marginTop: '12px', padding: '7px 18px', background: '#1e2535', border: '1px solid #2d3748', borderRadius: '6px', color: '#94a3b8', cursor: loading ? 'not-allowed' : 'pointer', fontSize: '13px' }}
        >
          {loading ? 'Loading…' : 'Load more'}
        </button>
      )}

      {/* Export */}
      <div style={{ marginTop: '24px', display: 'flex', gap: '8px', alignItems: 'center' }}>
        <input
          value={exportPath}
          onChange={(e) => setExportPath(e.target.value)}
          placeholder="/home/user/logs.csv"
          style={{ ...inputStyle, flex: 1 }}
        />
        <button
          onClick={handleExport}
          style={{ padding: '8px 18px', background: '#6366f1', border: 'none', borderRadius: '6px', color: '#fff', cursor: 'pointer', fontSize: '13px', fontWeight: 600 }}
        >
          Export CSV
        </button>
      </div>
      {exportMsg && (
        <div style={{ marginTop: '8px', fontSize: '12px', color: exportMsg.startsWith('Error') ? '#ef4444' : '#22c55e' }}>
          {exportMsg}
        </div>
      )}
    </div>
  );
};

const inputStyle: React.CSSProperties = {
  padding: '7px 10px',
  background: '#1e2535',
  border: '1px solid #2d3748',
  borderRadius: '6px',
  color: '#e2e8f0',
  fontSize: '13px',
};

export default LogsPage;
