import { Shield, Wifi, Monitor, AlertTriangle } from 'lucide-react';

interface StatusBarProps {
  firewallEnabled?: boolean;
  vpnConnected?: boolean;
  deviceCount?: number;
  threatCount?: number;
}

const StatusBar = ({
  firewallEnabled = false,
  vpnConnected = false,
  deviceCount = 0,
  threatCount = 0,
}: StatusBarProps) => {
  return (
    <div className="status-bar">
      <div className="status-item">
        <Shield size={14} />
        <span
          className="status-label"
          style={{ color: firewallEnabled ? 'var(--color-safe)' : 'var(--color-danger)' }}
        >
          Firewall: {firewallEnabled ? 'On' : 'Off'}
        </span>
      </div>

      <div className="status-item">
        <Wifi size={14} />
        <span
          className="status-label"
          style={{ color: vpnConnected ? 'var(--color-safe)' : 'var(--color-warning)' }}
        >
          VPN: {vpnConnected ? 'Connected' : 'Disconnected'}
        </span>
      </div>

      <div className="status-item">
        <Monitor size={14} />
        <span className="status-label">{deviceCount} Devices</span>
      </div>

      <div className="status-item">
        <AlertTriangle size={14} />
        <span
          className="status-label"
          style={{ color: threatCount > 0 ? 'var(--color-danger)' : 'var(--color-safe)' }}
        >
          {threatCount} Threats
        </span>
      </div>
    </div>
  );
};

export default StatusBar;
