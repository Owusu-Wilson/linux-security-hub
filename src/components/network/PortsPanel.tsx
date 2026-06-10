import type { OpenPort } from '../../types';

interface Props {
  ports: OpenPort[];
}

const PortsPanel = ({ ports }: Props) => (
  <section className="net-section">
    <div className="net-section-header">
      <h2 className="net-section-title">Open Ports</h2>
      <span className="net-badge">{ports.length}</span>
    </div>
    <div className="net-table-wrap">
      <table className="net-table">
        <thead>
          <tr>
            <th>Port</th>
            <th>Protocol</th>
            <th>Process</th>
          </tr>
        </thead>
        <tbody>
          {ports.length === 0 ? (
            <tr><td colSpan={3} className="net-empty">No open ports</td></tr>
          ) : ports.map((p, i) => (
            <tr key={i}>
              <td className="net-mono net-port">{p.port}</td>
              <td><span className="net-proto-badge">{p.protocol.toUpperCase()}</span></td>
              <td className="net-muted">{p.processName || '—'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  </section>
);

export default PortsPanel;
