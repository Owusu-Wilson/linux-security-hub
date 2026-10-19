import { create } from 'zustand';
import { listen } from '@tauri-apps/api/event';
import type { BackendReadiness, DashboardStatus, VpnProfile, Alert } from '../types';

interface SecurityState {
  dashboardStatus: DashboardStatus | null;
  backendReadiness: BackendReadiness | null;
  errors: Record<string, string>;
  killSwitchEnabled: boolean;
  vpnConnected: boolean;
  firewallEnabled: boolean;
  firewallStatusKnown: boolean;
  highAlertCount: number;

  setDashboardStatus: (status: DashboardStatus) => void;
  setBackendReadiness: (readiness: BackendReadiness) => void;
  setError: (module: string, error: string) => void;
  clearError: (module: string) => void;
  setKillSwitchEnabled: (enabled: boolean) => void;
  setVpnConnected: (connected: boolean) => void;
  setFirewallEnabled: (enabled: boolean) => void;
  setHighAlertCount: (count: number) => void;
  initEventListeners: () => Promise<() => void>;
}

export const useSecurityStore = create<SecurityState>((set) => ({
  dashboardStatus: null,
  backendReadiness: null,
  errors: {},
  killSwitchEnabled: false,
  vpnConnected: false,
  firewallEnabled: false,
  firewallStatusKnown: false,
  highAlertCount: 0,

  setDashboardStatus: (status) =>
    set({
      dashboardStatus: status,
      vpnConnected: status.vpnConnected,
      firewallEnabled: status.firewallEnabled,
      firewallStatusKnown: status.firewallStatusKnown,
      highAlertCount: status.highAlertCount,
    }),

  setBackendReadiness: (readiness) => set({ backendReadiness: readiness }),

  setError: (module, error) =>
    set((state) => ({ errors: { ...state.errors, [module]: error } })),

  clearError: (module) =>
    set((state) => {
      const next = { ...state.errors };
      delete next[module];
      return { errors: next };
    }),

  setKillSwitchEnabled: (enabled) => set({ killSwitchEnabled: enabled }),
  setVpnConnected: (connected) => set({ vpnConnected: connected }),
  setFirewallEnabled: (enabled) => set({ firewallEnabled: enabled, firewallStatusKnown: true }),
  setHighAlertCount: (count) => set({ highAlertCount: count }),

  initEventListeners: async () => {
    const unlistenVpn = await listen<VpnProfile>('vpn_state_changed', (event) => {
      const connected = event.payload.state === 'connected';
      set({ vpnConnected: connected });
    });

    const unlistenAlert = await listen<Alert>('new_alert', (event) => {
      if (event.payload.severity === 'High' && !event.payload.acknowledged) {
        set((state) => ({ highAlertCount: state.highAlertCount + 1 }));
      }
    });

    return () => {
      unlistenVpn();
      unlistenAlert();
    };
  },
}));
