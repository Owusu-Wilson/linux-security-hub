import { Shield, ShieldOff, ShieldAlert } from 'lucide-react';

interface Props {
  firewallEnabled: boolean;
  firewallStatusKnown: boolean;
  firewallToggling: boolean;
  disabled?: boolean;
  onToggle: () => void;
}

const FirewallPanel = ({
  firewallEnabled,
  firewallStatusKnown,
  firewallToggling,
  disabled = false,
  onToggle,
}: Props) => {
  const color = !firewallStatusKnown
    ? 'var(--color-warning, #f59e0b)'
    : firewallEnabled
      ? 'var(--color-safe)'
      : 'var(--color-danger)';
  const label = !firewallStatusKnown
    ? 'unknown'
    : firewallEnabled
      ? 'enabled'
      : 'disabled';
  const Icon = !firewallStatusKnown ? ShieldAlert : firewallEnabled ? Shield : ShieldOff;

  return (
    <section className="net-section">
      <div className="net-section-header">
        <h2 className="net-section-title">Firewall</h2>
      </div>
      <div className="net-firewall-row">
        <Icon size={20} style={{ color }} />
        <span className="net-firewall-label">
          UFW Firewall is <strong style={{ color }}>{label}</strong>
          {!firewallStatusKnown && (
            <span className="net-muted" style={{ marginLeft: 6 }}>
              — privileged service did not report a state
            </span>
          )}
        </span>
        <button
          className={`net-toggle ${firewallEnabled ? 'net-toggle--on' : 'net-toggle--off'}`}
          onClick={onToggle}
          disabled={firewallToggling || disabled || !firewallStatusKnown}
          aria-pressed={firewallEnabled}
          aria-label="Toggle firewall"
          title={disabled ? 'The privileged service is unavailable' : undefined}
        >
          <span className="net-toggle-thumb" />
        </button>
      </div>
    </section>
  );
};

export default FirewallPanel;
