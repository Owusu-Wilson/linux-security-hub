import { useCallback } from 'react';
import { Shield, Network, FileSearch, Cpu, KeyRound, Activity } from 'lucide-react';
import { getDashboardStatus } from '../hooks/useBackend';
import { usePolling } from '../hooks/usePolling';
import { useSecurityStore } from '../store/useSecurityStore';
import { useNavigate } from 'react-router-dom';

const MODULES = [
  { name: 'File Shield', icon: FileSearch, path: '/files', description: 'Scans any file added to or opened on your PC', color: '#22c55e' },
  { name: 'Behavior Shield', icon: Cpu, path: '/services', description: 'Warns you if any application behaves suspiciously', color: '#6366f1' },
  { name: 'Web Shield', icon: Network, path: '/network', description: 'Blocks web attacks & unsafe downloads', color: '#f97316' },
  { name: 'Mail Shield', icon: KeyRound, path: '/vpn', description: 'Blocks dangerous email attachments', color: '#ec4899' },
];

const Dashboard = () => {
  const { dashboardStatus, setDashboardStatus, setError, clearError } = useSecurityStore();
  const navigate = useNavigate();

  const fetchStatus = useCallback(async () => {
    try {
      const status = await getDashboardStatus();
      setDashboardStatus(status);
      clearError('dashboard');
    } catch (err) {
      setError('dashboard', String(err));
    }
  }, [setDashboardStatus, setError, clearError]);

  usePolling(fetchStatus, 30_000);

  const score = dashboardStatus?.securityScore ?? 0;
  const isProtected = score >= 50;
  const circumference = 2 * Math.PI * 70;
  const offset = circumference - (score / 100) * circumference;

  return (
    <div className="flex flex-col flex-1 w-full min-h-full">
      {/* Hero Section */}
      <div className="relative flex flex-col items-center pt-12 pb-8 overflow-hidden">
        <div className="absolute inset-0 pointer-events-none">
          <div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[500px] h-[500px] rounded-full opacity-[0.03]" style={{
            background: `radial-gradient(circle, ${isProtected ? '#22c55e' : '#ef4444'} 0%, transparent 70%)`,
          }} />
        </div>

        {/* Score Ring */}
        <div className="relative mb-6">
          <svg width="180" height="180" className="transform -rotate-90">
            <circle cx="90" cy="90" r="70" fill="none" stroke="#22263a" strokeWidth="10" />
            <circle
              cx="90" cy="90" r="70"
              fill="none"
              stroke={isProtected ? '#22c55e' : '#ef4444'}
              strokeWidth="10"
              strokeLinecap="round"
              strokeDasharray={circumference}
              strokeDashoffset={offset}
              style={{ transition: 'stroke-dashoffset 0.8s ease, stroke 0.3s ease' }}
            />
          </svg>
          <div className="absolute inset-0 flex items-center justify-center">
            <div className="flex flex-col items-center">
              <span className="text-4xl font-bold text-white">{score}</span>
              <span className="text-xs text-[#64748b] uppercase tracking-widest mt-1">Security</span>
            </div>
          </div>
        </div>

        <h1 className="text-3xl font-semibold text-white tracking-tight mb-2">
          Your system is <span className={isProtected ? 'text-[#22c55e]' : 'text-[#ef4444]'}>{isProtected ? 'protected' : 'at risk'}</span>
        </h1>
        <p className="text-sm text-[#94a3b8] mb-8">
          {isProtected
            ? 'All security modules are operating normally'
            : 'Some security measures need your attention'}
        </p>

        <button
          className="flex items-center gap-2 bg-[#22c55e] hover:bg-[#16a34a] text-white font-semibold text-sm tracking-wide px-8 py-3 rounded-lg transition-all hover:scale-105 active:scale-95 shadow-lg shadow-[#22c55e]/20"
        >
          <Activity size={16} />
          RUN SMART SCAN
        </button>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-4 gap-4 px-8 mb-8">
        {[
          { label: 'Firewall', value: dashboardStatus?.firewallEnabled ? 'Active' : 'Inactive', ok: dashboardStatus?.firewallEnabled, icon: Shield },
          { label: 'VPN', value: dashboardStatus?.vpnConnected ? 'Connected' : 'Disconnected', ok: dashboardStatus?.vpnConnected, icon: Network },
          { label: 'Devices', value: dashboardStatus?.activeDeviceCount ?? 0, ok: true, icon: Cpu },
          { label: 'Alerts', value: dashboardStatus?.highAlertCount ?? 0, ok: (dashboardStatus?.highAlertCount ?? 0) === 0, icon: FileSearch },
        ].map((stat, i) => (
          <div key={i} className="bg-[#1a1d27] border border-[#2d3348] rounded-xl p-5 flex items-center gap-4">
            <div className="w-11 h-11 rounded-lg flex items-center justify-center" style={{
              background: stat.ok ? 'rgba(34,197,94,0.1)' : 'rgba(239,68,68,0.1)',
            }}>
              <stat.icon size={20} style={{ color: stat.ok ? '#22c55e' : '#ef4444' }} />
            </div>
            <div>
              <p className="text-xs text-[#64748b] uppercase tracking-wider">{stat.label}</p>
              <p className="text-base font-semibold text-white" style={{ color: stat.ok ? '#22c55e' : '#ef4444' }}>
                {typeof stat.value === 'number' ? stat.value : stat.value}
              </p>
            </div>
          </div>
        ))}
      </div>

      {/* Module Cards */}
      <div className="px-8 pb-8">
        <h2 className="text-sm font-semibold text-[#64748b] uppercase tracking-wider mb-4">Security Modules</h2>
        <div className="grid grid-cols-4 gap-4">
          {MODULES.map((mod, idx) => (
            <div
              key={idx}
              className="group bg-[#1a1d27] border border-[#2d3348] rounded-xl p-6 cursor-pointer hover:border-[#22c55e]/40 hover:bg-[#1e2130] transition-all"
              onClick={() => navigate(mod.path)}
            >
              <div className="flex items-center justify-between mb-5">
                <div className="w-12 h-12 rounded-xl flex items-center justify-center" style={{
                  background: `${mod.color}15`,
                }}>
                  <mod.icon size={24} style={{ color: mod.color }} />
                </div>
                <div className="w-10 h-5 rounded-full bg-[#22c55e] relative">
                  <div className="absolute top-0.5 right-0.5 w-4 h-4 rounded-full bg-white shadow-sm" />
                </div>
              </div>
              <h3 className="text-sm font-semibold text-white mb-1.5">{mod.name}</h3>
              <p className="text-xs text-[#94a3b8] leading-relaxed">{mod.description}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};

export default Dashboard;
