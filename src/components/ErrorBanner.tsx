import { useSecurityStore } from '../store/useSecurityStore';

/**
 * Renders a dismissible banner for each module error stored in the Zustand
 * store.  Typically shown at the top of a page when a tool is unavailable.
 */
const ErrorBanner = ({ module }: { module: string }) => {
  const error = useSecurityStore((s) => s.errors[module]);
  const clearError = useSecurityStore((s) => s.clearError);

  if (!error) return null;

  const message = (() => {
    if (error.startsWith('tool_unavailable:')) {
      const tool = error.slice('tool_unavailable:'.length) || 'unknown';
      return `Required tool not found: ${tool}. Some features may be unavailable.`;
    }
    if (error.startsWith('unauthorized:')) {
      return 'This account is not enrolled for privileged operations. Ask an administrator to enroll it, then restart the app.';
    }
    if (error.startsWith('version_mismatch:')) {
      return 'The desktop app and privileged service versions are incompatible. Upgrade both packages and restart the app.';
    }
    if (error.startsWith('unavailable:')) {
      return 'The privileged service is unavailable. Install or start linux-security-hub.service, then try again.';
    }
    if (error.startsWith('timeout:')) {
      return 'The privileged service did not respond in time. Check its status and try again.';
    }
    return error;
  })();

  return (
    <div
      role="alert"
      style={{
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        padding: '10px 16px',
        background: '#3b1f1f',
        border: '1px solid #ef4444',
        borderRadius: '6px',
        color: '#fca5a5',
        fontSize: '13px',
        marginBottom: '16px',
      }}
    >
      <span>{message}</span>
      <button
        onClick={() => clearError(module)}
        aria-label="Dismiss error"
        style={{
          background: 'none',
          border: 'none',
          color: '#fca5a5',
          cursor: 'pointer',
          fontSize: '16px',
          lineHeight: 1,
          padding: '0 4px',
        }}
      >
        ×
      </button>
    </div>
  );
};

export default ErrorBanner;
