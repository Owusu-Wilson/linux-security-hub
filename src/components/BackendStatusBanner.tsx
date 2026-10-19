import { AlertTriangle, ShieldAlert, WifiOff } from 'lucide-react';
import { useSecurityStore } from '../store/useSecurityStore';

/**
 * Shows the state of the privileged helper. A missing service, an unenrolled
 * account, a protocol mismatch and missing tools are distinct, actionable
 * states; none of them silently disables a feature without explanation.
 */
const BackendStatusBanner = () => {
  const readiness = useSecurityStore((s) => s.backendReadiness);

  if (!readiness || readiness.state === 'ready') return null;

  const isDegraded = readiness.state === 'degraded';
  const icon = isDegraded ? <AlertTriangle size={16} /> : readiness.state === 'service_unavailable' ? <WifiOff size={16} /> : <ShieldAlert size={16} />;
  const palette = isDegraded
    ? { background: '#3b2f14', border: '#f59e0b', color: '#fcd34d' }
    : { background: '#3b1f1f', border: '#ef4444', color: '#fca5a5' };

  return (
    <div
      role="status"
      style={{
        display: 'flex',
        alignItems: 'flex-start',
        gap: 10,
        padding: '10px 16px',
        margin: '0 0 16px',
        background: palette.background,
        border: `1px solid ${palette.border}`,
        borderRadius: 6,
        color: palette.color,
        fontSize: 13,
      }}
    >
      <span style={{ marginTop: 1 }}>{icon}</span>
      <span>{readiness.message}</span>
    </div>
  );
};

export default BackendStatusBanner;
