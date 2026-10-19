import { useSecurityStore } from '../store/useSecurityStore';

/**
 * True when privileged actions may be attempted. While readiness is still
 * loading (`null`) actions are left enabled so the first render does not flash
 * a disabled interface; the daemon remains the authorization boundary.
 */
export function usePrivilegedAvailable(): boolean {
  const readiness = useSecurityStore((s) => s.backendReadiness);
  return (
    !readiness ||
    readiness.state === 'ready' ||
    readiness.state === 'degraded'
  );
}
