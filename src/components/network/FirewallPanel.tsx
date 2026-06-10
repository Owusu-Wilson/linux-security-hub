import { Shield, ShieldOff } from 'lucide-react';

interface Props {
  firewallEnabled: boolean;
  firewallToggling: boolean;
  onToggle: () => void;
}

const FirewallPanel = ({ firewallEnabled, firewallToggling, onToggle }: Props) => (
  <section className="net-section">
    <div className="net-section-header">
      <h2 className="net-section-title">Firewall</h2>
    </div>
    <div className="net-firewall-row">
      {firewallEnabled
        ? <Shield size={20} style={{ color: 'var(--color-safe)' }} />
        : <ShieldOff size={20} style={{ color: 'var(--color-danger)' }} />}
      <span className="net-firewall-label">
        UFW Firewall is{' '}
        <strong style={{ color: firewallEnabled ? 'var(--color-safe)' : 'var(--color-danger)' }}>
          {firewallEnabled ? 'enabled' : 'disabled'}
        </strong>
      </span>
      <button
        className={`net-toggle ${firewallEnabled ? 'net-toggle--on' : 'net-toggle--off'}`}
        onClick={onToggle}
        disabled={firewallToggling}
        aria-pressed={firewallEnabled}
        aria-label="Toggle firewall"
      >
        <span className="net-toggle-thumb" />
      </button>
    </div>
  </section>
);

export default FirewallPanel;
