import { Shield, Wifi, Monitor, AlertTriangle } from 'lucide-react';

interface StatusBarProps {
  firewallEnabled?: boolean;
  firewallStatusKnown?: boolean;
  vpnConnected?: boolean;
  backendAvailable?: boolean;
  deviceCount?: number;
  threatCount?: number;
}

const StatusBar = ({
  firewallEnabled = false,
  firewallStatusKnown = false,
  vpnConnected = false,
  backendAvailable = true,
  deviceCount = 0,
  threatCount = 0,
}: StatusBarProps) => {
  const firewallColor = !firewallStatusKnown
    ? 'text-[#f59e0b]'
    : firewallEnabled
      ? 'text-[#00a355]'
      : 'text-red-500';
  const vpnColor = !backendAvailable
    ? 'text-[#f59e0b]'
    : vpnConnected
      ? 'text-[#00a355]'
      : 'text-[#8a95a5]';

  return (
    <div className="h-8 bg-[#1c2230] border-t border-[#2a3344] flex items-center gap-6 px-4 shrink-0 shadow-sm z-20 overflow-hidden text-[#8a95a5]">
      <div className="flex items-center gap-2">
        <Shield size={13} className={firewallColor} />
        <span className={`text-[11px] font-medium tracking-wide ${firewallColor}`}>
          Firewall: {firewallStatusKnown ? (firewallEnabled ? 'ON' : 'OFF') : 'Unknown'}
        </span>
      </div>

      <div className="flex items-center gap-2">
        <Wifi size={13} className={vpnColor} />
        <span className={`text-[11px] font-medium tracking-wide ${vpnColor}`}>
          VPN: {backendAvailable ? (vpnConnected ? 'Connected' : 'Disconnected') : 'Unknown'}
        </span>
      </div>

      <div className="flex items-center gap-2">
        <Monitor size={13} />
        <span className="text-[11px] font-medium tracking-wide">
          {deviceCount} Devices
        </span>
      </div>

      <div className="flex items-center gap-2 ml-auto">
        <AlertTriangle size={13} className={threatCount > 0 ? 'text-red-500' : 'text-[#00a355]'} />
        <span className={`text-[11px] font-medium tracking-wide ${threatCount > 0 ? 'text-red-500' : 'text-[#00a355]'}`}>
          {threatCount} Threats
        </span>
      </div>
    </div>
  );
};

export default StatusBar;
