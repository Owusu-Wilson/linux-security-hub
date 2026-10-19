import { BrowserRouter, Routes, Route } from 'react-router-dom';
import Shell from './components/Shell';
import Dashboard from './pages/Dashboard';
import NetworkSecurity from './pages/NetworkSecurity';
import FileSecurity from './pages/FileSecurity';
import UsersPermissions from './pages/UsersPermissions';
import ServicesMonitoring from './pages/ServicesMonitoring';
import VpnManagement from './pages/VpnManagement';
import AlertsPage from './pages/AlertsPage';
import LogsPage from './pages/LogsPage';
import ConnectionMonitor from './pages/ConnectionMonitor';
import Onboarding from './pages/Onboarding';
import './App.css';

function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<Shell />}>
          <Route index element={<Dashboard />} />
          <Route path="/network" element={<NetworkSecurity />} />
          <Route path="/files" element={<FileSecurity />} />
          <Route path="/users" element={<UsersPermissions />} />
          <Route path="/services" element={<ServicesMonitoring />} />
          <Route path="/vpn" element={<VpnManagement />} />
          <Route path="/alerts" element={<AlertsPage />} />
          <Route path="/logs" element={<LogsPage />} />
          <Route path="/connections" element={<ConnectionMonitor />} />
          <Route path="/onboarding" element={<Onboarding />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}

export default App;
