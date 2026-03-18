import { useState, useEffect } from 'react';
import { listen } from '@tauri-apps/api/event';
import {
  startFileScan,
  getQuarantineList,
  restoreQuarantine,
  deleteQuarantine,
  setIntegrityBaseline,
  runIntegrityCheck,
} from '../hooks/useBackend';
import type { ScanProgress, ScanResult, QuarantineEntry, IntegrityCheckResult, ThreatEntry } from '../types';

type Tab = 'scan' | 'quarantine' | 'integrity';

const FileSecurity = () => {
  const [activeTab, setActiveTab] = useState<Tab>('scan');

  // --- Scan state ---
  const [scanPath, setScanPath] = useState('/home');
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);

  // --- Quarantine state ---
  const [quarantine, setQuarantine] = useState<QuarantineEntry[]>([]);
  const [quarantineLoading, setQuarantineLoading] = useState(false);

  // --- Integrity state ---
  const [integrityDir, setIntegrityDir] = useState('/etc');
  const [integrityResult, setIntegrityResult] = useState<IntegrityCheckResult | null>(null);
  const [integrityError, setIntegrityError] = useState<string | null>(null);
  const [integrityLoading, setIntegrityLoading] = useState(false);
  const [baselineMsg, setBaselineMsg] = useState<string | null>(null);

  // Listen to scan events
  useEffect(() => {
    const unlistenProgress = listen<ScanProgress>('scan_progress', (e) => {
      setProgress(e.payload);
    });
    const unlistenComplete = listen<ScanResult>('scan_complete', (e) => {
      setScanResult(e.payload);
      setScanning(false);
      setProgress(null);
    });
    return () => {
      unlistenProgress.then((f) => f());
      unlistenComplete.then((f) => f());
    };
  }, []);

  // Load quarantine when tab opens
  useEffect(() => {
    if (activeTab === 'quarantine') loadQuarantine();
  }, [activeTab]);

  const loadQuarantine = async () => {
    setQuarantineLoading(true);
    try {
      const list = await getQuarantineList();
      setQuarantine(list);
    } catch (e) {
      console.error(e);
    } finally {
      setQuarantineLoading(false);
    }
  };

  const handleScan = async () => {
    if (!scanPath.trim()) return;
    setScanError(null);
    setScanResult(null);
    setScanning(true);
    try {
      await startFileScan(scanPath.trim());
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      setScanError(msg.includes('tool_unavailable') ? 'clamscan is not installed on this system.' : msg);
      setScanning(false);
    }
  };

  const handleRestore = async (id: string) => {
    try {
      await restoreQuarantine(id);
      await loadQuarantine();
    } catch (e) {
      console.error(e);
    }
  };

  const handleDelete = async (id: string) => {
    try {
      await deleteQuarantine(id);
      await loadQuarantine();
    } catch (e) {
      console.error(e);
    }
  };

  const handleSetBaseline = async () => {
    if (!integrityDir.trim()) return;
    setBaselineMsg(null);
    try {
      await setIntegrityBaseline(integrityDir.trim());
      setBaselineMsg('Baseline set successfully.');
    } catch (e: unknown) {
      setBaselineMsg(`Error: ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const handleRunCheck = async () => {
    if (!integrityDir.trim()) return;
    setIntegrityError(null);
    setIntegrityResult(null);
    setIntegrityLoading(true);
    try {
      const result = await runIntegrityCheck(integrityDir.trim());
      setIntegrityResult(result);
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      setIntegrityError(msg.includes('no baseline') ? 'No baseline found. Set a baseline first.' : msg);
    } finally {
      setIntegrityLoading(false);
    }
  };

  const tabs: { id: Tab; label: string }[] = [
    { id: 'scan', label: 'Virus Scan' },
    { id: 'quarantine', label: 'Quarantine' },
    { id: 'integrity', label: 'Integrity Monitor' },
  ];

  return (
    <div style={{ padding: '24px', color: '#e2e8f0' }}>
      <h2 style={{ margin: '0 0 20px', fontSize: '20px', fontWeight: 600 }}>File Security</h2>

      {/* Tab header */}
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

      {/* Virus Scan Tab */}
      {activeTab === 'scan' && (
        <div>
          <div style={{ display: 'flex', gap: '8px', marginBottom: '16px' }}>
            <input
              value={scanPath}
              onChange={(e) => setScanPath(e.target.value)}
              placeholder="Path to scan (e.g. /home)"
              style={{
                flex: 1,
                padding: '8px 12px',
                background: '#1e2535',
                border: '1px solid #2d3748',
                borderRadius: '6px',
                color: '#e2e8f0',
                fontSize: '14px',
              }}
            />
            <button
              onClick={handleScan}
              disabled={scanning}
              style={{
                padding: '8px 20px',
                background: scanning ? '#374151' : '#6366f1',
                border: 'none',
                borderRadius: '6px',
                color: '#fff',
                cursor: scanning ? 'not-allowed' : 'pointer',
                fontSize: '14px',
                fontWeight: 600,
              }}
            >
              {scanning ? 'Scanning…' : 'Scan'}
            </button>
          </div>

          {scanError && (
            <div style={{ padding: '10px 14px', background: '#3b1f1f', border: '1px solid #ef4444', borderRadius: '6px', color: '#ef4444', marginBottom: '16px', fontSize: '13px' }}>
              {scanError}
            </div>
          )}

          {scanning && progress && (
            <div style={{ marginBottom: '16px' }}>
              <div style={{ fontSize: '13px', color: '#94a3b8', marginBottom: '6px' }}>
                Scanned {progress.scannedFiles} files — {progress.currentFile}
              </div>
              <div style={{ height: '6px', background: '#1e2535', borderRadius: '3px', overflow: 'hidden' }}>
                <div style={{ height: '100%', width: '60%', background: '#6366f1', borderRadius: '3px', animation: 'pulse 1.5s infinite' }} />
              </div>
            </div>
          )}

          {scanResult && (
            <div>
              <div style={{ display: 'flex', gap: '16px', marginBottom: '16px' }}>
                <StatCard label="Files Scanned" value={String(scanResult.scannedCount)} />
                <StatCard label="Threats Found" value={String(scanResult.threatCount)} danger={scanResult.threatCount > 0} />
                <StatCard label="Completed At" value={new Date(scanResult.completedAt).toLocaleTimeString()} />
              </div>

              {scanResult.threats.length > 0 ? (
                <div>
                  <div style={{ fontSize: '14px', fontWeight: 600, marginBottom: '8px', color: '#ef4444' }}>
                    Threats Detected
                  </div>
                  <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
                    <thead>
                      <tr style={{ borderBottom: '1px solid #2d3748', color: '#94a3b8' }}>
                        <th style={{ textAlign: 'left', padding: '8px 12px' }}>File</th>
                        <th style={{ textAlign: 'left', padding: '8px 12px' }}>Threat</th>
                      </tr>
                    </thead>
                    <tbody>
                      {scanResult.threats.map((t: ThreatEntry, i: number) => (
                        <tr key={i} style={{ borderBottom: '1px solid #1e2535' }}>
                          <td style={{ padding: '8px 12px', fontFamily: 'monospace', color: '#fca5a5' }}>{t.filePath}</td>
                          <td style={{ padding: '8px 12px', color: '#f97316' }}>{t.threatName}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div style={{ padding: '16px', background: '#1a2e1a', border: '1px solid #22c55e', borderRadius: '6px', color: '#22c55e', fontSize: '14px' }}>
                  No threats found. System is clean.
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Quarantine Tab */}
      {activeTab === 'quarantine' && (
        <div>
          {quarantineLoading ? (
            <div style={{ color: '#94a3b8', fontSize: '14px' }}>Loading…</div>
          ) : quarantine.length === 0 ? (
            <div style={{ color: '#94a3b8', fontSize: '14px' }}>No quarantined files.</div>
          ) : (
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
              <thead>
                <tr style={{ borderBottom: '1px solid #2d3748', color: '#94a3b8' }}>
                  <th style={{ textAlign: 'left', padding: '8px 12px' }}>Original Path</th>
                  <th style={{ textAlign: 'left', padding: '8px 12px' }}>Threat</th>
                  <th style={{ textAlign: 'left', padding: '8px 12px' }}>Quarantined At</th>
                  <th style={{ textAlign: 'left', padding: '8px 12px' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {quarantine.map((entry) => (
                  <tr key={entry.id} style={{ borderBottom: '1px solid #1e2535' }}>
                    <td style={{ padding: '8px 12px', fontFamily: 'monospace', color: '#e2e8f0' }}>{entry.originalPath}</td>
                    <td style={{ padding: '8px 12px', color: '#f97316' }}>{entry.threatName ?? '—'}</td>
                    <td style={{ padding: '8px 12px', color: '#94a3b8' }}>{new Date(entry.quarantinedAt).toLocaleString()}</td>
                    <td style={{ padding: '8px 12px' }}>
                      <div style={{ display: 'flex', gap: '8px' }}>
                        <ActionBtn label="Restore" color="#22c55e" onClick={() => handleRestore(entry.id)} />
                        <ActionBtn label="Delete" color="#ef4444" onClick={() => handleDelete(entry.id)} />
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {/* Integrity Monitor Tab */}
      {activeTab === 'integrity' && (
        <div>
          <div style={{ display: 'flex', gap: '8px', marginBottom: '12px' }}>
            <input
              value={integrityDir}
              onChange={(e) => setIntegrityDir(e.target.value)}
              placeholder="Directory to monitor (e.g. /etc)"
              style={{
                flex: 1,
                padding: '8px 12px',
                background: '#1e2535',
                border: '1px solid #2d3748',
                borderRadius: '6px',
                color: '#e2e8f0',
                fontSize: '14px',
              }}
            />
            <ActionBtn label="Set Baseline" color="#6366f1" onClick={handleSetBaseline} />
            <ActionBtn label="Run Check" color="#22c55e" onClick={handleRunCheck} disabled={integrityLoading} />
          </div>

          {baselineMsg && (
            <div style={{ padding: '8px 12px', background: '#1a2535', border: '1px solid #6366f1', borderRadius: '6px', color: '#a5b4fc', fontSize: '13px', marginBottom: '12px' }}>
              {baselineMsg}
            </div>
          )}

          {integrityError && (
            <div style={{ padding: '8px 12px', background: '#3b1f1f', border: '1px solid #ef4444', borderRadius: '6px', color: '#ef4444', fontSize: '13px', marginBottom: '12px' }}>
              {integrityError}
            </div>
          )}

          {integrityResult && (
            <div>
              <div style={{ fontSize: '13px', color: '#94a3b8', marginBottom: '12px' }}>
                Checked: {integrityResult.directory} — {new Date(integrityResult.checkedAt).toLocaleString()}
              </div>
              <IntegritySection title="Modified Files" files={integrityResult.modifiedFiles} color="#f97316" />
              <IntegritySection title="Added Files" files={integrityResult.addedFiles} color="#22c55e" />
              <IntegritySection title="Deleted Files" files={integrityResult.deletedFiles} color="#ef4444" />
              {integrityResult.modifiedFiles.length === 0 &&
                integrityResult.addedFiles.length === 0 &&
                integrityResult.deletedFiles.length === 0 && (
                  <div style={{ padding: '16px', background: '#1a2e1a', border: '1px solid #22c55e', borderRadius: '6px', color: '#22c55e', fontSize: '14px' }}>
                    No changes detected. Directory integrity is intact.
                  </div>
                )}
            </div>
          )}
        </div>
      )}
    </div>
  );
};

const StatCard = ({ label, value, danger }: { label: string; value: string; danger?: boolean }) => (
  <div style={{ padding: '12px 16px', background: '#1e2535', borderRadius: '8px', minWidth: '120px' }}>
    <div style={{ fontSize: '11px', color: '#94a3b8', marginBottom: '4px', textTransform: 'uppercase', letterSpacing: '0.05em' }}>{label}</div>
    <div style={{ fontSize: '20px', fontWeight: 700, color: danger ? '#ef4444' : '#e2e8f0' }}>{value}</div>
  </div>
);

const ActionBtn = ({ label, color, onClick, disabled }: { label: string; color: string; onClick: () => void; disabled?: boolean }) => (
  <button
    onClick={onClick}
    disabled={disabled}
    style={{
      padding: '6px 14px',
      background: 'transparent',
      border: `1px solid ${color}`,
      borderRadius: '5px',
      color,
      cursor: disabled ? 'not-allowed' : 'pointer',
      fontSize: '12px',
      fontWeight: 600,
      opacity: disabled ? 0.5 : 1,
    }}
  >
    {label}
  </button>
);

const IntegritySection = ({ title, files, color }: { title: string; files: string[]; color: string }) => {
  if (files.length === 0) return null;
  return (
    <div style={{ marginBottom: '16px' }}>
      <div style={{ fontSize: '13px', fontWeight: 600, color, marginBottom: '6px' }}>
        {title} ({files.length})
      </div>
      <div style={{ background: '#1e2535', borderRadius: '6px', padding: '8px 12px', maxHeight: '160px', overflowY: 'auto' }}>
        {files.map((f, i) => (
          <div key={i} style={{ fontFamily: 'monospace', fontSize: '12px', color: '#cbd5e1', padding: '2px 0' }}>{f}</div>
        ))}
      </div>
    </div>
  );
};

export default FileSecurity;
