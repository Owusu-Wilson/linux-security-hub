import type { ActiveConnection } from '../../types';

interface Props {
  connections: ActiveConnection[];
}

const ConnectionsPanel = ({ connections }: Props) => (
  <section className="net-section">
    <div className="net-section-header">
      <h2 className="net-section-title">Active Connections</h2>
      <span className="net-badge">{connections.length}</span>
    </div>
    <div className="net-table-wrap">
      <table className="net-table">
        <thead>
          <tr>
            <th>Protocol</th>
            <th>Local Address</th>
            <th>Remote Address</th>
            <th>State</th>
            <th>Process</th>
          </tr>
        </thead>
        <tbody>
          {connections.length === 0 ? (
            <tr><td colSpan={5} className="net-empty">No active connections</td></tr>
          ) : connections.map((c, i) => (
            <tr key={i}>
              <td><span className="net-proto-badge">{c.protocol.toUpperCase()}</span></td>
              <td className="net-mono">{c.localAddress}</td>
              <td className="net-mono">{c.remoteAddress}</td>
              <td>
                <span className={`net-state-badge net-state-badge--${c.state.toLowerCase()}`}>
                  {c.state}
                </span>
              </td>
              <td className="net-muted">{c.processName || '—'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  </section>
);

export default ConnectionsPanel;
