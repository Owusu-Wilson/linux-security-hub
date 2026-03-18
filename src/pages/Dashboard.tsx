import { useCallback } from 'react';
import { Network, FileSearch, Users, Cpu, KeyRound } from 'lucide-react';
import ShieldIndicator from '../components/ShieldIndicator';
import ModuleCard from '../components/ModuleCard';
import { getDashboardStatus } from '../hooks/useBackend';
import { usePolling } from '../hooks/usePolling';
import { useSecurityStore } from '../store/useSecurityStore';

const MODULES = [
  { name: 'Network', icon: <Network size={28} />, path: '/network' },
  { name: 'File Security', icon: <FileSearch size={28} />, path: '/files' },
  { name: 'Users', icon: <Users size={28} />, path: '/users' },
  { name: 'Services', icon: <Cpu size={28} />, path: '/services' },
  { name: 'VPN', icon: <KeyRound size={28} />, path: '/vpn' },
];

const Dashboard = () => {
  const { dashboardStatus, setDashboardStatus, setError, clearError } = useSecurityStore();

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
  const vpnOk = dashboardStatus?.vpnConnected ?? false;
  const firewallOk = dashboardStatus?.firewallEnabled ?? false;

  const moduleStatus = (name: string): { status: string; ok?: boolean } => {
    switch (name) {
      case 'Network':
        return { status: firewallOk ? 'Firewall active' : 'Firewall off', ok: firewallOk };
      case 'VPN':
        return { status: vpnOk ? 'Connected' : 'Disconnected', ok: vpnOk };
      default:
        return { status: 'View details' };
    }
  };

  return (
    <div className="dashboard">
      <div className="dashboard-hero">
        <ShieldIndicator score={score} />
        <div className="dashboard-score">
          <span className="dashboard-score-value">{score}</span>
          <span className="dashboard-score-label">Security Score</span>
        </div>
      </div>

      <div className="dashboard-cards">
        {MODULES.map(({ name, icon, path }) => {
          const { status, ok } = moduleStatus(name);
          return (
            <ModuleCard
              key={path}
              icon={icon}
              name={name}
              status={status}
              path={path}
              statusOk={ok}
            />
          );
        })}
      </div>
    </div>
  );
};

export default Dashboard;
