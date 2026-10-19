import { useEffect } from 'react';
import { Outlet, useLocation } from 'react-router-dom';
import Sidebar from './Sidebar';
import { Bell, Menu, Minus, X, Shield } from 'lucide-react';
import { useSecurityStore } from '../store/useSecurityStore';
import { getDashboardStatus, getBackendReadiness } from '../hooks/useBackend';
import StatusBar from './StatusBar';
import BackendStatusBanner from './BackendStatusBanner';

const Shell = () => {
  const store = useSecurityStore();
  const location = useLocation();
  const isDashboard = location.pathname === '/';
  
  useEffect(() => {
    let cleanup: (() => void) | undefined;
    store.initEventListeners().then((fn) => { cleanup = fn; });
    return () => { cleanup?.(); };
  }, []);

  useEffect(() => {
    const fetch = () => {
      getDashboardStatus()
        .then(store.setDashboardStatus)
        .catch(() => {});
      getBackendReadiness()
        .then(store.setBackendReadiness)
        .catch(() => {});
    };
    fetch();
    const id = setInterval(fetch, 30_000);
    return () => clearInterval(id);
  }, []);

  return (
    <div className="flex h-screen w-full bg-[#181d28] text-white font-sans flex-col overflow-hidden">
      {/* Top Bar */}
      <div className="h-14 flex items-center justify-between px-5 shrink-0 z-20" style={{marginLeft:10, marginRight:10}}>
        <div className="flex items-center gap-3 " >
          <div className="w-[30px] h-[30px] rounded-full bg-[#ff7a00] flex items-center justify-center shadow-lg">
            <Shield size={16} fill="white" className="text-white" />
          </div>
          <span className="font-semibold tracking-[0.02em] text-[15px] pt-[2px]">Linux Security Hub</span>
        </div>
        <div className="flex items-center gap-6 text-[#8a95a5]">
          <button className="flex items-center gap-2 hover:text-white transition-colors relative">
            <Bell size={18} strokeWidth={2} />
            <span className="text-[13px] font-medium tracking-wide">Notifications</span>
            {store.highAlertCount > 0 && (
              <span className="absolute -top-1 -left-2 w-[18px] h-[18px] bg-[#e3243b] rounded-full text-[10px] text-white flex items-center justify-center font-bold">
                {store.highAlertCount}
              </span>
            )}
          </button>
          <button className="flex items-center gap-2 hover:text-white transition-colors">
            <Menu size={18} strokeWidth={2} />
            <span className="text-[13px] font-medium tracking-wide">Menu</span>
          </button>
          {/* Window Controls Mock */}
          <div className="flex items-center gap-4 ml-6 pl-6 border-l border-[#2e3748]">
            <Minus size={18} className="cursor-pointer hover:text-white" />
            <span className="w-3 h-3 border border-current rounded-sm cursor-pointer hover:text-white"></span>
            <X size={18} className="cursor-pointer hover:text-white" />
          </div>
        </div>
      </div >

      <div className="flex flex-1 overflow-hidden">
        <Sidebar />
        <div className="flex-1 flex flex-col overflow-hidden relative bg-[#181d28]">
          <div className={`flex-1 overflow-auto relative ${isDashboard ? 'p-5' : 'p-7'}`}>
            <BackendStatusBanner />
            <Outlet />
          </div>
          <StatusBar
            firewallEnabled={store.firewallEnabled}
            firewallStatusKnown={store.firewallStatusKnown}
            vpnConnected={store.vpnConnected}
            backendAvailable={
              !store.backendReadiness ||
              store.backendReadiness.state === 'ready' ||
              store.backendReadiness.state === 'degraded'
            }
            deviceCount={store.dashboardStatus?.activeDeviceCount ?? 0}
            threatCount={store.dashboardStatus?.highAlertCount ?? 0}
          />
        </div>
      </div>
    </div>
  );
};

export default Shell;
