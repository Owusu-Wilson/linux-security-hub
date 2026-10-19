import { NavLink } from 'react-router-dom';
import {
  ShieldCheck,
  Activity,
  Network,
  Users,
  Lock,
  Check,
  Radio,
  Package
} from 'lucide-react';

const NAV_ITEMS = [
  { path: '/',           label: 'Status',    icon: ShieldCheck, hasCheck: true },
  { path: '/network',    label: 'Network',   icon: Network, badge: 'NEW' },
  { path: '/users',      label: 'Users',     icon: Users },
  { path: '/services',   label: 'Services',  icon: Activity },
  { path: '/vpn',        label: 'VPN',       icon: Lock },
  { path: '/alerts',     label: 'Alerts',    icon: Activity },
  { path: '/connections', label: 'Monitors', icon: Radio },
  { path: '/onboarding', label: 'Deps', icon: Package },
];

const Sidebar = () => {
  return (
    <nav className="w-[115px] bg-[#1c2230] flex flex-col items-center py-5 flex-shrink-0 relative overflow-y-auto overflow-x-hidden border-r border-[#202736]">
      {NAV_ITEMS.map(({ path, label, icon: Icon, hasCheck, badge }) => (
        <NavLink
          key={path}
          to={path}
          end={path === '/'}
          className={({ isActive }) =>
            `flex flex-col items-center justify-center w-23.75 h-20 rounded-xl mb-3 transition-colors relative ${
              isActive 
                ? 'bg-[#293244] text-white' 
                : 'text-[#8a95a5] hover:bg-[#202736] hover:text-white'
            }`
          }
        >
          {({ isActive }) => (
            <>
              {badge && (
                <div className="absolute top-1 right-1 bg-[#00a355] text-white text-[9px] font-bold px-1.5 py-0.5 rounded-sm tracking-wider">
                  {badge}
                </div>
              )}
              <div className="relative mb-1.5">
                <Icon size={26} strokeWidth={1.5} className={isActive ? 'text-white' : 'text-[#8a95a5]'} />
                {hasCheck && (
                  <div className="absolute -bottom-0.5 -right-0.5 w-[14px] h-[14px] bg-[#00a355] rounded-full flex items-center justify-center border-2 border-[#1c2230]">
                    <Check size={8} strokeWidth={4} className="text-white" />
                  </div>
                )}
              </div>
              <span className="text-[13px] font-medium tracking-wide">{label}</span>
            </>
          )}
        </NavLink>
      ))}


    </nav>
  );
};

export default Sidebar;
