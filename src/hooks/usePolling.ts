import { useEffect, useRef } from 'react';

/**
 * Generic polling hook that calls `callback` immediately on mount,
 * then repeatedly on the given `intervalMs`.
 *
 * The callback is re-invoked only after the previous call resolves,
 * preventing overlapping requests.
 */
export function usePolling(callback: () => void | Promise<void>, intervalMs: number) {
  const callbackRef = useRef(callback);

  // Keep ref up-to-date so stale closures don't accumulate
  useEffect(() => {
    callbackRef.current = callback;
  }, [callback]);

  useEffect(() => {
    let cancelled = false;

    const run = async () => {
      if (!cancelled) {
        await callbackRef.current();
      }
    };

    run();

    const id = setInterval(run, intervalMs);

    return () => {
      cancelled = true;
      clearInterval(id);
    };
  }, [intervalMs]);
}
