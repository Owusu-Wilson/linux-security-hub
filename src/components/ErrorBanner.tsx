import { useSecurityStore } from '../store/useSecurityStore';

/**
 * Renders a dismissible banner for each module error stored in the Zustand
 * store.  Typically shown at the top of a page when a tool is unavailable.
 */
const ErrorBanner = ({ module }: { module: string }) => {
  const error = useSecurityStore((s) => s.errors[module]);
  const clearError = useSecurityStore((s) => s.clearError);

  if (!error) return null;

  const isToolUnavailable = error.includes('tool_unavailable');
  const message = isToolUnavailable
    ? `Required tool not found: ${error.split(':')[1] ?? 'unknown'}. Some features may be unavailable.`
    : error;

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
