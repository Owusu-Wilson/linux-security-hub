import { NavLink } from 'react-router-dom';
import {
  ShieldCheck,
  Fingerprint,
  Activity,
  Network,
  Users,
  Lock,
  Check
} from 'lucide-react';

const NAV_ITEMS = [
  { path: '/',         label: 'Status',      icon: ShieldCheck, hasCheck: true },
  { path: '/network',  label: 'Network',     icon: Network, badge: 'NEW' },
  { path: '/files',    label: 'Files',       icon: Fingerprint },
  { path: '/users',    label: 'Users',       icon: Users },
  { path: '/services', label: 'Services',    icon: Activity },
  { path: '/vpn',      label: 'VPN',         icon: Lock },
  { path: '/alerts',   label: 'Alerts',      icon: Activity },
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

      <div className="mt-auto w-full px-3 flex flex-col gap-4">
        <NavLink
            to="/logs"
            className="flex flex-col items-center justify-center w-full h-[80px] rounded-xl hover:bg-[#202736] text-[#8a95a5] hover:text-white transition-colors"
        >
             <div className="flex flex-wrap w-[18px] h-[18px] gap-[2px] mb-1.5">
                 {[...Array(9)].map((_, i) => (
                    <div key={i} className="w-[4px] h-[4px] border border-current"></div>
                 ))}
             </div>
             <span className="text-[13px] font-medium tracking-wide">More apps</span>
        </NavLink>
        <button className="w-fit self-center  bg-[#00a355] hover:bg-[#00c566] text-white text-[12px] font-bold tracking-wider px-3 rounded shadow-lg transition-colors">
          GO PREMIUM
        </button>

      </div>
    </nav>
  );
};

export default Sidebar;
