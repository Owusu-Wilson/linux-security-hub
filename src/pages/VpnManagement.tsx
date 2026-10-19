import { useState, useEffect, useCallback } from 'react';
import { listen } from '@tauri-apps/api/event';
import {
  getVpnProfiles,
  connectVpn,
  disconnectVpn,
  setKillSwitch,
  setVpnAutoconnect,
  generateWireguardKeys,
  writeWireguardConfig,
  wireguardUp,
  wireguardDown,
  getWireguardTelemetry,
} from '../hooks/useBackend';
import type { VpnProfile, WireguardKeyPair, WireguardTelemetry, WireguardConfigInput } from '../types';
import { usePrivilegedAvailable } from '../hooks/usePrivilegedAvailable';

type Tab = 'nmcli' | 'wireguard';

const VpnManagement = () => {
  const [tab, setTab] = useState<Tab>('nmcli');

  return (
    <div style={{ padding: '24px', color: '#e2e8f0' }}>
      <h2 style={{ margin: '0 0 24px', fontSize: '20px', fontWeight: 600 }}>VPN Management</h2>

      {/* Tabs */}
      <div style={{ display: 'flex', gap: '4px', marginBottom: '24px' }}>
        <TabButton active={tab === 'nmcli'} onClick={() => setTab('nmcli')}>
          VPN Profiles
        </TabButton>
        <TabButton active={tab === 'wireguard'} onClick={() => setTab('wireguard')}>
          WireGuard
        </TabButton>
      </div>

      {tab === 'nmcli' && <NmcliPanel />}
      {tab === 'wireguard' && <WireguardPanel />}
    </div>
  );
};

// ── Nmcli VPN Profiles Panel (existing functionality) ────────────────────────

const NmcliPanel = () => {
  const privilegedAvailable = usePrivilegedAvailable();
  const [profiles, setProfiles] = useState<VpnProfile[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [actionLoading, setActionLoading] = useState(false);
  const [killSwitch, setKillSwitchState] = useState(false);

  const loadProfiles = useCallback(async () => {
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
  }, [selected]);

  useEffect(() => {
    loadProfiles();
    const unsub = listen<VpnProfile>('vpn_state_changed', (e) => {
      setProfiles((prev) =>
        prev.map((p) => p.name === e.payload.name ? { ...p, state: e.payload.state } : p)
      );
    });
    return () => { unsub.then((f) => f()); };
  }, [loadProfiles]);

  const selectedProfile = profiles.find((p) => p.name === selected) ?? null;

  const handleConnect = async () => {
    if (!selected) return;
    setActionLoading(true);
    setActionError(null);
    try {
      const updated = await connectVpn(selected);
      setProfiles((prev) => prev.map((p) => p.name === updated.name ? updated : p));
    } catch (e: unknown) {
      setActionError(e instanceof Error ? e.message : String(e));
    } finally {
      setActionLoading(false);
    }
  };

  const handleDisconnect = async () => {
    if (!selected) return;
    setActionLoading(true);
    setActionError(null);
    try {
      const updated = await disconnectVpn(selected);
      setProfiles((prev) => prev.map((p) => p.name === updated.name ? updated : p));
    } catch (e: unknown) {
      setActionError(e instanceof Error ? e.message : String(e));
    } finally {
      setActionLoading(false);
    }
  };

  const handleKillSwitch = async (enable: boolean) => {
    setActionError(null);
    try {
      await setKillSwitch(enable);
      setKillSwitchState(enable);
    } catch (e: unknown) {
      setActionError(e instanceof Error ? e.message : String(e));
    }
  };

  const handleAutoconnect = async (name: string, enable: boolean) => {
    setActionError(null);
    try {
      await setVpnAutoconnect(name, enable);
      setProfiles((prev) => prev.map((p) => p.name === name ? { ...p, autoConnect: enable } : p));
    } catch (e: unknown) {
      setActionError(e instanceof Error ? e.message : String(e));
    }
  };

  const isConnected = selectedProfile?.state === 'connected';
  const isConnecting = selectedProfile?.state === 'connecting';

  return (
    <>
      {loading && <div style={{ color: '#94a3b8', fontSize: '14px' }}>Loading VPN profiles…</div>}
      {error && (
        <div style={{ padding: '10px 14px', background: '#3b1f1f', border: '1px solid #ef4444', borderRadius: '6px', color: '#ef4444', fontSize: '13px', marginBottom: '16px' }}>
          {error}
        </div>
      )}
      {actionError && (
        <div role="alert" style={{ padding: '10px 14px', background: '#3b1f1f', border: '1px solid #ef4444', borderRadius: '6px', color: '#ef4444', fontSize: '13px', marginBottom: '16px' }}>
          VPN action failed: {actionError}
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
                <Toggle enabled={killSwitch} disabled={!privilegedAvailable} onChange={() => handleKillSwitch(!killSwitch)} />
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
                      <button onClick={handleDisconnect} disabled={actionLoading || !privilegedAvailable} style={btnStyle('#ef4444', actionLoading || !privilegedAvailable)}>
                        {actionLoading ? 'Disconnecting…' : 'Disconnect'}
                      </button>
                    ) : (
                      <button onClick={handleConnect} disabled={actionLoading || isConnecting || !privilegedAvailable} style={btnStyle('#22c55e', actionLoading || isConnecting || !privilegedAvailable)}>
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
                      Stores the autoconnect preference in NetworkManager
                    </div>
                  </div>
                  <Toggle
                    enabled={selectedProfile.autoConnect}
                    disabled={!privilegedAvailable}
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
    </>
  );
};

// ── WireGuard Panel ──────────────────────────────────────────────────────────

const INITIAL_FORM: WireguardConfigInput = {
  privateKey: '',
  localIpAddress: '10.0.0.2/32',
  dnsServer: '127.0.0.1',
  peerPublicKey: '',
  peerEndpoint: '',
  allowedIps: '0.0.0.0/0, ::/0',
};

const WireguardPanel = () => {
  const privilegedAvailable = usePrivilegedAvailable();
  const [form, setForm] = useState<WireguardConfigInput>({ ...INITIAL_FORM });
  const [keys, setKeys] = useState<WireguardKeyPair | null>(null);
  const [generating, setGenerating] = useState(false);
  const [saving, setSaving] = useState(false);
  const [actionLoading, setActionLoading] = useState(false);
  const [telemetry, setTelemetry] = useState<WireguardTelemetry[] | null>(null);
  const [wgConnected, setWgConnected] = useState(false);
  const [wgError, setWgError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const pollTelemetry = useCallback(async () => {
    try {
      const data = await getWireguardTelemetry('wg0');
      setTelemetry(data);
      setWgConnected(data.length > 0);
    } catch {
      setWgConnected(false);
    }
  }, []);

  useEffect(() => {
    pollTelemetry();
    const id = setInterval(pollTelemetry, 5000);
    return () => clearInterval(id);
  }, [pollTelemetry]);

  const update = (field: keyof WireguardConfigInput, value: string) =>
    setForm((prev) => ({ ...prev, [field]: value }));

  const handleGenerateKeys = async () => {
    setGenerating(true);
    setStatusMsg(null);
    try {
      const k = await generateWireguardKeys();
      setKeys(k);
      setForm((prev) => ({ ...prev, privateKey: k.privateKey }));
      setStatusMsg('Key pair generated');
    } catch (e: unknown) {
      setStatusMsg(`Key generation failed: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setGenerating(false);
    }
  };

  const handleSaveConnect = async () => {
    setSaving(true);
    setWgError(null);
    setStatusMsg(null);
    try {
      await writeWireguardConfig(form);
      setStatusMsg('Config written by the privileged service to /etc/wireguard/wg0.conf');
      await wireguardUp('wg0');
      setStatusMsg('WireGuard interface wg0 is up');
      await pollTelemetry();
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      setWgError(msg);
      setStatusMsg(null);
    } finally {
      setSaving(false);
    }
  };

  const handleDisconnect = async () => {
    setActionLoading(true);
    try {
      await wireguardDown('wg0');
      setWgConnected(false);
      setTelemetry(null);
      setStatusMsg('WireGuard interface wg0 brought down');
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      setWgError(msg);
    } finally {
      setActionLoading(false);
    }
  };

  const primaryPeer = telemetry && telemetry.length > 0 ? telemetry[0] : null;
  const connected = wgConnected;

  return (
    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '24px' }}>
      {/* Left: config form */}
      <div>
        <div style={{ fontSize: '12px', color: '#94a3b8', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: '12px' }}>
          Create WireGuard Profile
        </div>

        <div style={{ background: '#1e2535', borderRadius: '12px', padding: '20px' }}>
          {/* Private Key + Generate */}
          <div style={{ marginBottom: '16px' }}>
            <label style={labelStyle}>Private Key</label>
            <div style={{ display: 'flex', gap: '8px' }}>
              <input
                value={form.privateKey}
                onChange={(e) => update('privateKey', e.target.value)}
                placeholder="Enter or generate a private key"
                style={inputStyle}
              />
              <button onClick={handleGenerateKeys} disabled={generating || !privilegedAvailable} style={secBtnStyle(generating || !privilegedAvailable)}>
                {generating ? '…' : 'Generate'}
              </button>
            </div>
            {keys && (
              <div style={{ fontSize: '11px', color: '#64748b', marginTop: '4px' }}>
                Public key: <span style={{ color: '#94a3b8', fontFamily: 'monospace' }}>{keys.publicKey}</span>
              </div>
            )}
          </div>

          {/* Local IP Address */}
          <div style={{ marginBottom: '16px' }}>
            <label style={labelStyle}>Local IP Address</label>
            <input
              value={form.localIpAddress}
              onChange={(e) => update('localIpAddress', e.target.value)}
              placeholder="10.0.0.2/32"
              style={inputStyle}
            />
          </div>

          {/* DNS Server */}
          <div style={{ marginBottom: '16px' }}>
            <label style={labelStyle}>DNS Server</label>
            <input
              value={form.dnsServer ?? ''}
              onChange={(e) => update('dnsServer', e.target.value)}
              placeholder="127.0.0.1"
              style={inputStyle}
            />
          </div>

          {/* Peer Public Key */}
          <div style={{ marginBottom: '16px' }}>
            <label style={labelStyle}>Peer Public Key</label>
            <input
              value={form.peerPublicKey}
              onChange={(e) => update('peerPublicKey', e.target.value)}
              placeholder="Peer's WireGuard public key"
              style={inputStyle}
            />
          </div>

          {/* Peer Endpoint */}
          <div style={{ marginBottom: '16px' }}>
            <label style={labelStyle}>Peer Endpoint</label>
            <input
              value={form.peerEndpoint}
              onChange={(e) => update('peerEndpoint', e.target.value)}
              placeholder="vpn.example.com:51820"
              style={inputStyle}
            />
          </div>

          {/* Allowed IPs */}
          <div style={{ marginBottom: '20px' }}>
            <label style={labelStyle}>Allowed IPs</label>
            <input
              value={form.allowedIps ?? ''}
              onChange={(e) => update('allowedIps', e.target.value)}
              placeholder="0.0.0.0/0, ::/0"
              style={inputStyle}
            />
          </div>

          {statusMsg && (
            <div style={{ padding: '8px 12px', background: '#1a3a2a', border: '1px solid #22c55e', borderRadius: '6px', color: '#22c55e', fontSize: '12px', marginBottom: '12px' }}>
              {statusMsg}
            </div>
          )}

          {wgError && (
            <div style={{ padding: '8px 12px', background: '#3b1f1f', border: '1px solid #ef4444', borderRadius: '6px', color: '#ef4444', fontSize: '12px', marginBottom: '12px' }}>
              {wgError}
            </div>
          )}

          <div style={{ display: 'flex', gap: '8px' }}>
            {connected ? (
              <button onClick={handleDisconnect} disabled={actionLoading || !privilegedAvailable} style={btnStyle('#ef4444', actionLoading || !privilegedAvailable)}>
                {actionLoading ? 'Disconnecting…' : 'Disconnect'}
              </button>
            ) : (
              <button onClick={handleSaveConnect} disabled={saving || !privilegedAvailable} style={btnStyle('#6366f1', saving || !privilegedAvailable)}>
                {saving ? 'Saving & Connecting…' : 'Save & Connect'}
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Right: telemetry / status */}
      <div>
        <div style={{ fontSize: '12px', color: '#94a3b8', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: '12px' }}>
          Connection Status
        </div>

        <div style={{ background: '#1e2535', borderRadius: '12px', padding: '24px' }}>
          {telemetry === null && !connected ? (
            <div style={{ color: '#64748b', fontSize: '14px', textAlign: 'center', padding: '32px 0' }}>
              No WireGuard interface detected.
              <br />
              <span style={{ fontSize: '12px' }}>Create a profile and connect above.</span>
            </div>
          ) : (
            <>
              <div style={{ display: 'flex', justifyContent: 'center', marginBottom: '24px' }}>
                <ConnectionIndicator state={connected ? 'connected' : 'disconnected'} />
              </div>

              {primaryPeer && (
                <div style={{ display: 'grid', gap: '12px' }}>
                  <TelemetryRow label="Interface" value={primaryPeer.interfaceName} />
                  <TelemetryRow label="Endpoint" value={primaryPeer.endpointIp ?? '(none)'} />
                  <TelemetryRow
                    label="Handshake"
                    value={
                      primaryPeer.latestHandshake
                        ? new Date(primaryPeer.latestHandshake).toLocaleString()
                        : 'Never'
                    }
                  />
                  <TelemetryRow label="Received" value={formatBytes(primaryPeer.bytesReceived)} />
                  <TelemetryRow label="Sent" value={formatBytes(primaryPeer.bytesSent)} />
                </div>
              )}

              {telemetry && telemetry.length > 1 && (
                <div style={{ marginTop: '16px', fontSize: '12px', color: '#64748b' }}>
                  {telemetry.length - 1} additional peer(s)
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
};

// ── Shared sub-components ────────────────────────────────────────────────────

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

const Toggle = ({ enabled, disabled = false, onChange }: { enabled: boolean; disabled?: boolean; onChange: () => void }) => (
  <button
    onClick={onChange}
    disabled={disabled}
    title={disabled ? 'The privileged service is unavailable' : undefined}
    style={{
      width: '36px', height: '20px', borderRadius: '10px',
      background: enabled ? '#6366f1' : '#374151',
      border: 'none', cursor: disabled ? 'not-allowed' : 'pointer', position: 'relative', transition: 'background 0.2s',
      opacity: disabled ? 0.5 : 1,
    }}
  >
    <span style={{
      position: 'absolute', top: '3px', left: enabled ? '18px' : '3px',
      width: '14px', height: '14px', borderRadius: '50%', background: '#fff', transition: 'left 0.2s',
    }} />
  </button>
);

const TabButton = ({ active, onClick, children }: { active: boolean; onClick: () => void; children: React.ReactNode }) => (
  <button
    onClick={onClick}
    style={{
      padding: '8px 20px',
      borderRadius: '8px',
      border: 'none',
      cursor: 'pointer',
      fontSize: '13px',
      fontWeight: 600,
      background: active ? '#6366f1' : '#1e2535',
      color: active ? '#fff' : '#94a3b8',
      transition: 'background 0.2s',
    }}
  >
    {children}
  </button>
);

const TelemetryRow = ({ label, value }: { label: string; value: string }) => (
  <div style={{ display: 'flex', justifyContent: 'space-between', padding: '8px 12px', background: '#181d28', borderRadius: '6px' }}>
    <span style={{ fontSize: '12px', color: '#94a3b8' }}>{label}</span>
    <span style={{ fontSize: '13px', fontWeight: 500, fontFamily: 'monospace' }}>{value}</span>
  </div>
);

// ── Style helpers ────────────────────────────────────────────────────────────

const labelStyle: React.CSSProperties = {
  display: 'block', fontSize: '12px', color: '#94a3b8', marginBottom: '4px',
};

const inputStyle: React.CSSProperties = {
  width: '100%', padding: '8px 12px', borderRadius: '6px', border: '1px solid #2e3748',
  background: '#181d28', color: '#e2e8f0', fontSize: '13px', fontFamily: 'monospace',
  outline: 'none', boxSizing: 'border-box',
};

function secBtnStyle(disabled: boolean): React.CSSProperties {
  return {
    padding: '8px 16px', background: disabled ? '#374151' : '#2e3748',
    border: '1px solid #4b5563', borderRadius: '6px', color: '#e2e8f0',
    cursor: disabled ? 'not-allowed' : 'pointer', fontSize: '12px', fontWeight: 600,
    whiteSpace: 'nowrap',
  };
}

function btnStyle(color: string, disabled: boolean): React.CSSProperties {
  return {
    padding: '10px 24px', background: disabled ? '#374151' : color,
    border: 'none', borderRadius: '8px', color: '#fff',
    cursor: disabled ? 'not-allowed' : 'pointer', fontSize: '14px', fontWeight: 600,
    transition: 'background 0.2s',
  };
}

function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB'];
  const i = Math.floor(Math.log(bytes) / Math.log(1024));
  const clamped = Math.min(i, units.length - 1);
  return `${(bytes / Math.pow(1024, clamped)).toFixed(1)} ${units[clamped]}`;
}

export default VpnManagement;
