import { useSecurityStore } from '../store/useSecurityStore';

/**
 * Renders a small inline badge when a module has a partial-result /
 * permission-denied error.  Suitable for placing next to a section heading.
 */
const ErrorBadge = ({ module }: { module: string }) => {
  const error = useSecurityStore((s) => s.errors[module]);

  if (!error) return null;

  const isPermission = error.includes('permission_denied');
  const label = isPermission ? 'partial results' : 'error';

  return (
    <span
      title={error}
      style={{
        marginLeft: '8px',
        padding: '1px 7px',
        background: '#3b1f1f',
        border: '1px solid #ef4444',
        borderRadius: '4px',
        fontSize: '10px',
        color: '#ef4444',
        fontWeight: 600,
        textTransform: 'uppercase',
        letterSpacing: '0.04em',
        cursor: 'help',
      }}
    >
      {label}
    </span>
  );
};

export default ErrorBadge;
