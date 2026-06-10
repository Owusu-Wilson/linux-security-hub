import { Wifi, Network } from 'lucide-react';
import type { NetworkDevice, NetworkInfo } from '../../types';

interface Props {
  networkInfo: NetworkInfo | null;
  devices: NetworkDevice[];
}

const DevicesPanel = ({ networkInfo, devices }: Props) => (
  <div className="net-tab-content">
    {networkInfo && (
      <div className="net-conn-card">
        <span className="net-conn-icon">
          {networkInfo.connectionType === 'wifi'
            ? <Wifi size={22} style={{ color: 'var(--color-safe)' }} />
            : <Network size={22} style={{ color: 'var(--color-safe)' }} />}
        </span>
        <div className="net-conn-info">
          <span className="net-conn-name">
            {networkInfo.connectionType === 'wifi' ? 'Wi-Fi' : 'Ethernet'}
            {' — '}
            {networkInfo.interfaceName}
          </span>
          <span className="net-conn-meta">{networkInfo.ipAddress}</span>
        </div>
        <span className="net-conn-badge">Connected</span>
      </div>
    )}

    <section className="net-section">
      <div className="net-section-header">
        <h2 className="net-section-title">Connected Devices</h2>
        <span className="net-badge">{devices.length}</span>
      </div>
      <div className="net-table-wrap">
        <table className="net-table">
          <thead>
            <tr>
              <th>IP Address</th>
              <th>Hostname</th>
              <th>MAC Address</th>
              <th>Vendor</th>
              <th>Device Type</th>
            </tr>
          </thead>
          <tbody>
            {devices.length === 0 ? (
              <tr><td colSpan={5} className="net-empty">No devices found</td></tr>
            ) : devices.map((d) => (
              <tr key={d.ip}>
                <td className="net-mono">{d.ip}</td>
                <td>{d.hostname || '—'}</td>
                <td className="net-mono net-muted">{d.macAddress || '—'}</td>
                <td className="net-muted">{d.vendor || '—'}</td>
                <td>
                  {d.deviceType
                    ? <span className="net-proto-badge">{d.deviceType}</span>
                    : '—'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  </div>
);

export default DevicesPanel;
