import { useEffect } from 'react';
import { Outlet } from 'react-router-dom';
import Sidebar from './Sidebar';
import StatusBar from './StatusBar';
import { useSecurityStore } from '../store/useSecurityStore';
import { getDashboardStatus } from '../hooks/useBackend';

const Shell = () => {
  const store = useSecurityStore();

  // Init event listeners once on mount
  useEffect(() => {
    let cleanup: (() => void) | undefined;
    store.initEventListeners().then((fn) => { cleanup = fn; });
    return () => { cleanup?.(); };
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // Poll dashboard status every 30s to keep StatusBar in sync
  useEffect(() => {
    const fetch = () =>
      getDashboardStatus()
        .then(store.setDashboardStatus)
        .catch(() => {});
    fetch();
    const id = setInterval(fetch, 30_000);
    return () => clearInterval(id);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <div className="shell">
      <Sidebar />
      <div className="shell-main">
        <div className="shell-content">
          <Outlet />
        </div>
        <StatusBar
          firewallEnabled={store.firewallEnabled}
          vpnConnected={store.vpnConnected}
          deviceCount={store.dashboardStatus?.activeDeviceCount ?? 0}
          threatCount={store.dashboardStatus?.highAlertCount ?? 0}
        />
      </div>
    </div>
  );
};

export default Shell;
