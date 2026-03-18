import { Outlet } from 'react-router-dom';
import Sidebar from './Sidebar';
import StatusBar from './StatusBar';

const Shell = () => {
  return (
    <div className="shell">
      <Sidebar />
      <div className="shell-main">
        <div className="shell-content">
          <Outlet />
        </div>
        <StatusBar />
      </div>
    </div>
  );
};

export default Shell;
