import { useEffect, useState } from 'react';
import { NavLink } from 'react-router-dom';
import {
  LayoutDashboard,
  Network,
  FileSearch,
  Users,
  Cpu,
  KeyRound,
  Bell,
  ScrollText,
  ShieldCheck,
} from 'lucide-react';
import { useSecurityStore } from '../store/useSecurityStore';

interface NavItem {
  path: string;
  label: string;
  icon: React.ReactNode;
}

const PRIMARY_NAV: NavItem[] = [
  { path: '/',         label: 'Dashboard',          icon: <LayoutDashboard size={18} /> },
  { path: '/network',  label: 'Network Security',    icon: <Network size={18} /> },
  { path: '/files',    label: 'File Security',       icon: <FileSearch size={18} /> },
  { path: '/users',    label: 'Users & Permissions', icon: <Users size={18} /> },
  { path: '/services', label: 'Services',            icon: <Cpu size={18} /> },
  { path: '/vpn',      label: 'VPN',                 icon: <KeyRound size={18} /> },
];

const SECONDARY_NAV: NavItem[] = [
  { path: '/alerts', label: 'Alerts', icon: <Bell size={18} /> },
  { path: '/logs',   label: 'Logs',   icon: <ScrollText size={18} /> },
];

const COLLAPSE_WIDTH = 900;

const Sidebar2 = () => {
  const [collapsed, setCollapsed] = useState(window.innerWidth < COLLAPSE_WIDTH);
  const highAlertCount = useSecurityStore((s) => s.highAlertCount);

  useEffect(() => {
    const handleResize = () => setCollapsed(window.innerWidth < COLLAPSE_WIDTH);
    window.addEventListener('resize', handleResize);
    return () => window.removeEventListener('resize', handleResize);
  }, []);

  const renderItem = ({ path, label, icon }: NavItem) => (
    <li key={path}>
      <NavLink
        to={path}
        end={path === '/'}
        className={({ isActive }) =>
          `sb2-link${isActive ? ' sb2-link--active' : ''}`
        }
        title={collapsed ? label : undefined}
      >
        <span className="sb2-icon">{icon}</span>
        {!collapsed && (
          <>
            <span className="sb2-label">{label}</span>
            {path === '/alerts' && highAlertCount > 0 && (
              <span className="sb2-alert-badge">{highAlertCount}</span>
            )}
          </>
        )}
        {collapsed && path === '/alerts' && highAlertCount > 0 && (
          <span className="sb2-alert-dot" />
        )}
      </NavLink>
    </li>
  );

  return (
    <nav
      className={`sb2${collapsed ? ' sb2--collapsed' : ''}`}
      aria-label="Main navigation"
    >
      {/* Brand */}
      <div className="sb2-brand">
        <span className="sb2-brand-icon">
          <ShieldCheck size={22} />
        </span>
        {!collapsed && (
          <div className="sb2-brand-text">
            <span className="sb2-brand-name">Security Center</span>
            <span className="sb2-brand-sub">Linux</span>
          </div>
        )}
      </div>

      {/* Primary nav */}
      <ul className="sb2-nav">
        {PRIMARY_NAV.map(renderItem)}
      </ul>

      {/* Divider + secondary nav */}
      <div className="sb2-divider" />
      <ul className="sb2-nav sb2-nav--secondary">
        {SECONDARY_NAV.map(renderItem)}
      </ul>
    </nav>
  );
};

export default Sidebar2;
