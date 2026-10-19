import { useState, useEffect, useCallback } from 'react';
import { Check, Copy, RefreshCw, Shield, Package, AlertTriangle, Terminal } from 'lucide-react';
import { checkDependencies, getDependencyInstallGuidance } from '../hooks/useBackend';
import type { DependencyInfo } from '../types';

const CATEGORY_ORDER = ['Core', 'Firewall', 'Security', 'VPN', 'Network', 'System'];

const Onboarding = () => {
  const [deps, setDeps] = useState<DependencyInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [guidance, setGuidance] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const fetchDeps = useCallback(async () => {
    setLoading(true);
    setError(null);
    setGuidance(null);
    setCopied(false);
    try {
      const data = await checkDependencies();
      setDeps(data);
      if (data.some((d) => !d.installed)) {
        setGuidance(await getDependencyInstallGuidance());
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchDeps();
  }, [fetchDeps]);

  const handleCopy = async () => {
    if (!guidance) return;
    try {
      await navigator.clipboard.writeText(guidance);
      setCopied(true);
    } catch {
      setError('Could not copy to the clipboard. Select the command and copy it manually.');
    }
  };

  const missingCount = deps.filter((d) => !d.installed).length;
  const installedCount = deps.filter((d) => d.installed).length;
  const totalCount = deps.length;

  const grouped = CATEGORY_ORDER
    .map((cat) => ({ category: cat, items: deps.filter((d) => d.category === cat) }))
    .filter((g) => g.items.length > 0);

  return (
    <div style={{ padding: '24px', color: '#e2e8f0', maxWidth: 900, margin: '0 auto' }}>
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 8 }}>
        <div>
          <h2 style={{ margin: 0, fontSize: '22px', fontWeight: 700, display: 'flex', alignItems: 'center', gap: 10 }}>
            <Package size={24} /> System Dependencies
          </h2>
          <p style={{ margin: '4px 0 0', fontSize: '13px', color: '#94a3b8' }}>
            Check for required system utilities. Missing packages are installed by an administrator.
          </p>
        </div>
        <button onClick={fetchDeps} disabled={loading}
          style={{ padding: '8px 16px', background: '#1e2535', border: '1px solid #2d3748', borderRadius: 6, color: '#94a3b8', cursor: 'pointer', fontSize: 13, display: 'flex', alignItems: 'center', gap: 6 }}>
          <RefreshCw size={14} className={loading ? 'spin' : ''} /> Refresh
        </button>
      </div>

      {/* Progress summary */}
      <div style={{ marginBottom: 24, marginTop: 16, display: 'flex', gap: 16 }}>
        <div style={{ flex: 1, padding: '16px', background: '#1a1f2e', borderRadius: 10, border: '1px solid #2d3748' }}>
          <div style={{ fontSize: 28, fontWeight: 700, color: '#22c55e' }}>{installedCount}<span style={{ fontSize: 16, color: '#64748b', fontWeight: 400 }}>/{totalCount}</span></div>
          <div style={{ fontSize: 12, color: '#94a3b8', marginTop: 4 }}>Dependencies installed</div>
        </div>
        <div style={{ flex: 1, padding: '16px', background: '#1a1f2e', borderRadius: 10, border: '1px solid #2d3748' }}>
          <div style={{ fontSize: 28, fontWeight: 700, color: missingCount > 0 ? '#f97316' : '#22c55e' }}>{missingCount}</div>
          <div style={{ fontSize: 12, color: '#94a3b8', marginTop: 4 }}>Missing</div>
        </div>
        <div style={{ flex: 1, padding: '16px', background: '#1a1f2e', borderRadius: 10, border: '1px solid #2d3748' }}>
          <div style={{ fontSize: 28, fontWeight: 700, color: missingCount > 0 ? '#6366f1' : '#64748b' }}>
            {missingCount > 0 ? 'Admin' : 'None'}
          </div>
          <div style={{ fontSize: 12, color: '#94a3b8', marginTop: 4 }}>Action required</div>
        </div>
      </div>

      {loading && (
        <div style={{ textAlign: 'center', padding: 40, color: '#94a3b8' }}>
          <RefreshCw size={24} className="spin" style={{ marginBottom: 12 }} />
          <div>Checking dependencies…</div>
        </div>
      )}

      {!loading && error && (
        <div style={{ padding: 12, background: '#3d1a1a', border: '1px solid #ef4444', borderRadius: 8, color: '#fca5a5', fontSize: 13 }}>
          {error}
        </div>
      )}

      {!loading && !error && (
        <>
          {/* Dependency groups */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            {grouped.map(({ category, items }) => (
              <div key={category} style={{ background: '#1a1f2e', borderRadius: 10, border: '1px solid #2d3748', overflow: 'hidden' }}>
                <div style={{ padding: '10px 16px', background: '#1e2535', borderBottom: '1px solid #2d3748' }}>
                  <span style={{ fontWeight: 600, fontSize: 13, color: '#e2e8f0' }}>{category}</span>
                </div>
                {items.map((dep) => (
                  <div key={dep.binary} style={{ padding: '10px 16px', borderBottom: '1px solid #2d3748', display: 'flex', alignItems: 'center', gap: 12, opacity: dep.installed ? 0.7 : 1 }}>
                    <div style={{ flexShrink: 0, width: 28, height: 28, borderRadius: 8, display: 'flex', alignItems: 'center', justifyContent: 'center', background: dep.installed ? '#143d1a' : '#3d1a1a' }}>
                      {dep.installed ? <Check size={14} color="#22c55e" /> : <AlertTriangle size={14} color="#ef4444" />}
                    </div>
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div style={{ fontSize: 13, fontWeight: 600 }}>
                        {dep.binary}
                        <span style={{ fontWeight: 400, color: '#64748b', marginLeft: 8, fontSize: 12 }}>{dep.packageName}</span>
                      </div>
                      <div style={{ fontSize: 12, color: '#94a3b8', marginTop: 2, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                        {dep.description}
                      </div>
                    </div>
                    <div style={{ flexShrink: 0 }}>
                      {dep.installed ? (
                        <span style={{ fontSize: 11, color: '#22c55e', padding: '2px 8px', background: '#143d1a', borderRadius: 4 }}>Installed</span>
                      ) : (
                        <span style={{ fontSize: 11, color: '#ef4444', padding: '2px 8px', background: '#3d1a1a', borderRadius: 4 }}>Missing</span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            ))}
          </div>

          {/* Administrator guidance */}
          {missingCount > 0 && (
            <div style={{ marginTop: 24, padding: 16, background: '#1a1f2e', border: '1px solid #2d3748', borderRadius: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 14, fontWeight: 600, marginBottom: 8 }}>
                <Terminal size={16} /> Install missing dependencies
              </div>
              <p style={{ margin: '0 0 12px', fontSize: 13, color: '#94a3b8' }}>
                Linux Security Hub does not run package managers or request elevation. Ask an administrator to run this
                command in a terminal, then refresh this page.
              </p>
              <pre style={{ margin: 0, padding: 12, background: '#0f1117', border: '1px solid #2d3748', borderRadius: 8, fontSize: 12, color: '#cbd5e1', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                {guidance ?? 'Loading administrator command…'}
              </pre>
              <button
                onClick={handleCopy}
                disabled={!guidance}
                style={{ marginTop: 12, padding: '8px 16px', background: '#6366f1', border: 'none', borderRadius: 6, color: 'white', cursor: guidance ? 'pointer' : 'not-allowed', fontSize: 13, fontWeight: 600, display: 'inline-flex', alignItems: 'center', gap: 6 }}
              >
                <Copy size={14} /> {copied ? 'Copied' : 'Copy command'}
              </button>
            </div>
          )}

          {installedCount === totalCount && (
            <div style={{ marginTop: 24, padding: 20, background: '#143d1a', border: '1px solid #22c55e', borderRadius: 10, textAlign: 'center' }}>
              <Shield size={32} color="#22c55e" style={{ marginBottom: 8 }} />
              <div style={{ fontSize: 16, fontWeight: 600, color: '#22c55e' }}>All dependencies satisfied</div>
              <div style={{ fontSize: 13, color: '#94a3b8', marginTop: 4 }}>Your system has all required utilities installed.</div>
            </div>
          )}
        </>
      )}
    </div>
  );
};

export default Onboarding;
