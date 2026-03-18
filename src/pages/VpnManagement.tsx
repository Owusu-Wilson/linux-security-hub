import { useState, useEffect } from 'react';
import { listen } from '@tauri-apps/api/event';
import {
  getVpnProfiles,
  connectVpn,
  disconnectVpn,
  setKillSwitch,
  setVpnAutoconnect,
} from '../hooks/useBackend';
import type { VpnProfile } from '../types';

const VpnManagement = () => {
  const [profiles, setProfiles] = useState<VpnProfile[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [actionLoading, setActionLoading] = useState(false);
  const [killSwitch, setKillSwitchState] = useState(false);

  useEffect(() => {
    loadProfiles();
    const unsub = listen<VpnProfile>('vpn_state_changed', (e) => {
      setProfiles((prev) =>
        prev.map((p) => p.name === e.payload.name ? { ...p, state: e.payload.state } : p)
      );
    });
    return () => { unsub.then((f) => f()); };
  }, []);

  const loadProfiles = async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await getVpnProfiles();
      setProfiles(list);
      if (list.length > 0 && !selected) setSelected(list[0].name);
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      setError(msg.includes('tool_unavailable') ? 'nmcli is not available on this system.' : msg);
    } finally {
      setLoading(false);
    }
  };

  const selectedProfile = profiles.find((p) => p.name === selected) ?? null;

  const handleConnect = async () => {
    if (!selected) return;
    setActionLoading(true);
    try {
      const updated = await connectVpn(selected);
      setProfiles((prev) => prev.map((p) => p.name === updated.name ? updated : p));
    } catch (e: unknown) {
      alert(e instanceof Error ? e.message : String(e));
    } finally {
      setActionLoading(false);
    }
  };

  const handleDisconnect = async () => {
    if (!selected) return;
    setActionLoading(true);
    try {
      const updated = await disconnectVpn(selected);
      setProfiles((prev) => prev.map((p) => p.name === updated.name ? updated : p));
    } catch (e: unknown) {
      alert(e instanceof Error ? e.message : String(e));
    } finally {
      setActionLoading(false);
    }
  };

  const handleKillSwitch = async (enable: boolean) => {
    try {
      await setKillSwitch(enable);
      setKillSwitchState(enable);
    } catch (e: unknown) {
      alert(e instanceof Error ? e.message : String(e));
    }
  };

  const handleAutoconnect = async (name: string, enable: boolean) => {
    try {
      await setVpnAutoconnect(name, enable);
      setProfiles((prev) => prev.map((p) => p.name === name ? { ...p, autoConnect: enable } : p));
    } catch (e: unknown) {
      alert(e instanceof Error ? e.message : String(e));
    }
  };

  const isConnected = selectedProfile?.state === 'connected';
  const isConnecting = selectedProfile?.state === 'connecting';

  return (
    <div style={{ padding: '24px', color: '#e2e8f0' }}>
      <h2 style={{ margin: '0 0 24px', fontSize: '20px', fontWeight: 600 }}>VPN Management</h2>

      {loading && <div style={{ color: '#94a3b8', fontSize: '14px' }}>Loading VPN profiles…</div>}
      {error && (
        <div style={{ padding: '10px 14px', background: '#3b1f1f', border: '1px solid #ef4444', borderRadius: '6px', color: '#ef4444', fontSize: '13px', marginBottom: '16px' }}>
          {error}
        </div>
      )}

      {!loading && !error && (
        <div style={{ display: 'grid', gridTemplateColumns: '280px 1fr', gap: '24px' }}>
          {/* Left: profile list */}
          <div>
            <div style={{ fontSize: '12px', color: '#94a3b8', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: '8px' }}>
              Profiles
            </div>
            {profiles.length === 0 ? (
              <div style={{ color: '#64748b', fontSize: '13px' }}>No VPN profiles found.</div>
            ) : (
              profiles.map((p) => (
                <div
                  key={p.name}
                  onClick={() => setSelected(p.name)}
                  style={{
                    padding: '10px 14px',
                    borderRadius: '8px',
                    marginBottom: '4px',
                    cursor: 'pointer',
                    background: selected === p.name ? '#252840' : '#1e2535',
                    border: selected === p.name ? '1px solid #6366f1' : '1px solid transparent',
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                  }}
                >
                  <div>
                    <div style={{ fontSize: '13px', fontWeight: 500 }}>{p.name}</div>
                    <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>{p.type}</div>
                  </div>
                  <StateDot state={p.state} />
                </div>
              ))
            )}

            {/* Kill switch */}
            <div style={{ marginTop: '20px', padding: '14px', background: '#1e2535', borderRadius: '8px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <div>
                  <div style={{ fontSize: '13px', fontWeight: 500 }}>Kill Switch</div>
                  <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>Block traffic if VPN drops</div>
                </div>
                <Toggle enabled={killSwitch} onChange={() => handleKillSwitch(!killSwitch)} />
              </div>
            </div>
          </div>

          {/* Right: selected profile detail */}
          <div>
            {selectedProfile ? (
              <div>
                <div style={{ padding: '24px', background: '#1e2535', borderRadius: '12px', marginBottom: '16px', textAlign: 'center' }}>
                  <div style={{ fontSize: '24px', fontWeight: 700, marginBottom: '4px' }}>{selectedProfile.name}</div>
                  <div style={{ fontSize: '13px', color: '#94a3b8', marginBottom: '24px' }}>{selectedProfile.type}</div>

                  <ConnectionIndicator state={selectedProfile.state} />

                  <div style={{ marginTop: '24px' }}>
                    {isConnected ? (
                      <button
                        onClick={handleDisconnect}
                        disabled={actionLoading}
                        style={btnStyle('#ef4444', actionLoading)}
                      >
                        {actionLoading ? 'Disconnecting…' : 'Disconnect'}
                      </button>
                    ) : (
                      <button
                        onClick={handleConnect}
                        disabled={actionLoading || isConnecting}
                        style={btnStyle('#22c55e', actionLoading || isConnecting)}
                      >
                        {isConnecting ? 'Connecting…' : actionLoading ? 'Connecting…' : 'Connect'}
                      </button>
                    )}
                  </div>
                </div>

                {/* Auto-connect toggle */}
                <div style={{ padding: '14px 16px', background: '#1e2535', borderRadius: '8px', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <div>
                    <div style={{ fontSize: '13px', fontWeight: 500 }}>Auto-connect on startup</div>
                    <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>
                      Creates a systemd user service unit
                    </div>
                  </div>
                  <Toggle
                    enabled={selectedProfile.autoConnect}
                    onChange={() => handleAutoconnect(selectedProfile.name, !selectedProfile.autoConnect)}
                  />
                </div>
              </div>
            ) : (
              <div style={{ color: '#64748b', fontSize: '14px' }}>Select a profile to manage.</div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};

const StateDot = ({ state }: { state: string }) => {
  const color = state === 'connected' ? '#22c55e' : state === 'connecting' ? '#f97316' : '#4b5563';
  return (
    <span style={{ width: '8px', height: '8px', borderRadius: '50%', background: color, display: 'inline-block' }} />
  );
};

const ConnectionIndicator = ({ state }: { state: string }) => {
  const color = state === 'connected' ? '#22c55e' : state === 'connecting' ? '#f97316' : '#4b5563';
  const label = state === 'connected' ? 'Connected' : state === 'connecting' ? 'Connecting…' : 'Disconnected';
  return (
    <div style={{ display: 'inline-flex', alignItems: 'center', gap: '8px', padding: '8px 20px', background: `${color}18`, border: `1px solid ${color}`, borderRadius: '20px' }}>
      <span style={{ width: '10px', height: '10px', borderRadius: '50%', background: color }} />
      <span style={{ fontSize: '14px', fontWeight: 600, color }}>{label}</span>
    </div>
  );
};

const Toggle = ({ enabled, onChange }: { enabled: boolean; onChange: () => void }) => (
  <button
    onClick={onChange}
    style={{
      width: '36px', height: '20px', borderRadius: '10px',
      background: enabled ? '#6366f1' : '#374151',
      border: 'none', cursor: 'pointer', position: 'relative', transition: 'background 0.2s',
    }}
  >
    <span style={{
      position: 'absolute', top: '3px', left: enabled ? '18px' : '3px',
      width: '14px', height: '14px', borderRadius: '50%', background: '#fff', transition: 'left 0.2s',
    }} />
  </button>
);

function btnStyle(color: string, disabled: boolean): React.CSSProperties {
  return {
    padding: '10px 32px', background: disabled ? '#374151' : color,
    border: 'none', borderRadius: '8px', color: '#fff',
    cursor: disabled ? 'not-allowed' : 'pointer', fontSize: '15px', fontWeight: 600,
    transition: 'background 0.2s',
  };
}

export default VpnManagement;
