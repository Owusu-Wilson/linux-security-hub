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
} from 'lucide-react';
import { useSecurityStore } from '../store/useSecurityStore';

interface NavItem {
  path: string;
  label: string;
  icon: React.ReactNode;
}

const NAV_ITEMS: NavItem[] = [
  { path: '/',         label: 'Status',    icon: <LayoutDashboard size={26} /> },
  { path: '/network',  label: 'Network',   icon: <Network size={26} /> },
  { path: '/files',    label: 'Files',     icon: <FileSearch size={26} /> },
  { path: '/users',    label: 'Users',     icon: <Users size={26} /> },
  { path: '/services', label: 'Services',  icon: <Cpu size={26} /> },
  { path: '/vpn',      label: 'VPN',       icon: <KeyRound size={26} /> },
  { path: '/alerts',   label: 'Alerts',    icon: <Bell size={26} /> },
  { path: '/logs',     label: 'Logs',      icon: <ScrollText size={26} /> },
];

const COLLAPSE_WIDTH = 900;

const Sidebar = () => {
  const [collapsed, setCollapsed] = useState(window.innerWidth < COLLAPSE_WIDTH);
  const highAlertCount = useSecurityStore((s) => s.highAlertCount);

  useEffect(() => {
    const handleResize = () => setCollapsed(window.innerWidth < COLLAPSE_WIDTH);
    window.addEventListener('resize', handleResize);
    return () => window.removeEventListener('resize', handleResize);
  }, []);

  return (
    <nav
      className={`sidebar${collapsed ? ' sidebar--collapsed' : ''}`}
      aria-label="Main navigation"
    >
      <ul className="sidebar-nav">
        {NAV_ITEMS.map(({ path, label, icon }) => (
          <li key={path} className="sidebar-nav-item">
            <NavLink
              to={path}
              end={path === '/'}
              className={({ isActive }) =>
                `sidebar-link${isActive ? ' sidebar-link--active' : ''}`
              }
              title={label}
            >
              <span className="sidebar-icon">
                {icon}
                {path === '/alerts' && highAlertCount > 0 && (
                  <span className="sidebar-alert-dot" />
                )}
              </span>
              <span className="sidebar-label">{label}</span>
            </NavLink>
          </li>
        ))}
      </ul>
    </nav>
  );
};

export default Sidebar;
