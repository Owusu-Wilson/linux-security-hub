import { useState, useEffect, useMemo } from 'react';
import { getServices, getProcesses, setServiceStartup } from '../hooks/useBackend';
import { usePrivilegedAvailable } from '../hooks/usePrivilegedAvailable';
import type { ServiceInfo, ProcessInfo } from '../types';

type Tab = 'services' | 'processes';
type StateFilter = 'all' | 'active' | 'inactive';

// ---------------------------------------------------------------------------
// Service categories
// ---------------------------------------------------------------------------
type ServiceCategory = 'web' | 'database' | 'container' | 'networking' | 'security' | 'desktop' | 'monitoring' | 'cicd' | 'fileshare' | 'system';

const CATEGORY_LABELS: Record<ServiceCategory, string> = {
  web: 'Web Hosting',
  database: 'Database',
  container: 'Virtualization',
  networking: 'Networking',
  security: 'Security',
  desktop: 'Desktop',
  monitoring: 'Monitoring',
  cicd: 'CI/CD',
  fileshare: 'File Sharing',
  system: 'System',
};

// ---------------------------------------------------------------------------
// Well-known services — logo from Simple Icons via jsDelivr CDN
// ---------------------------------------------------------------------------
interface KnownService {
  /** substring to match against the systemd unit name (lowercase) */
  match: string;
  match2?: string;
  label: string;
  /** Simple Icons slug — https://simpleicons.org */
  icon: string;
  /** brand hex color */
  color: string;
  category: ServiceCategory;
}

const KNOWN_SERVICES: KnownService[] = [
  { match: 'apache2',    label: 'Apache',      icon: 'apache',         color: '#D22128', category: 'web' },
  { match: 'httpd',      label: 'Apache',      icon: 'apache',         color: '#D22128', category: 'web' },
  { match: 'nginx',      label: 'Nginx',       icon: 'nginx',          color: '#009639', category: 'web' },
  { match: 'docker',     label: 'Docker',      icon: 'docker',         color: '#2496ED', category: 'container' },
  { match: 'bluetooth',  label: 'Bluetooth',   icon: 'bluetooth',      color: '#0082FC', category: 'desktop' },
  { match: 'mysql',      label: 'MySQL',       icon: 'mysql',          color: '#4479A1', category: 'database' },
  { match: 'mariadb',    label: 'MariaDB',     icon: 'mariadb',        color: '#003545', category: 'database' },
  { match: 'postgresql', label: 'PostgreSQL',  icon: 'postgresql',     color: '#4169E1', category: 'database' },
  { match: 'redis',      label: 'Redis',       icon: 'redis',          color: '#FF4438', category: 'database' },
  { match: 'mongodb',    label: 'MongoDB',     icon: 'mongodb',        color: '#47A248', category: 'database' },
  { match: 'ssh',        label: 'SSH',         icon: 'openssh',        color: '#000000', category: 'networking' },
  { match: 'sshd',       label: 'SSH',         icon: 'openssh',        color: '#000000', category: 'networking' },
  { match: 'ufw',        label: 'UFW',         icon: 'ubuntu',         color: '#E95420', category: 'security' },
  { match: 'firewalld',  label: 'Firewalld',   icon: 'redhat',         color: '#EE0000', category: 'security' },
  { match: 'cups',       label: 'CUPS',        icon: 'linux',          color: '#FCC624', category: 'desktop' },
  { match: 'avahi',      label: 'Avahi',       icon: 'linux',          color: '#FCC624', category: 'networking' },
  { match: 'NetworkManager', match2: 'networkmanager', label: 'NetworkManager', icon: 'gnome', color: '#4A86CF', category: 'networking' },
  { match: 'snapd',      label: 'Snapd',       icon: 'snapcraft',      color: '#82BEA0', category: 'system' },
  { match: 'flatpak',    label: 'Flatpak',     icon: 'flatpak',        color: '#4A90D9', category: 'system' },
  { match: 'containerd', label: 'containerd',  icon: 'containerd',     color: '#575757', category: 'container' },
  { match: 'podman',     label: 'Podman',      icon: 'podman',         color: '#892CA0', category: 'container' },
  { match: 'tor',        label: 'Tor',         icon: 'torproject',     color: '#7D4698', category: 'security' },
  { match: 'openvpn',    label: 'OpenVPN',     icon: 'openvpn',        color: '#EA7E20', category: 'networking' },
  { match: 'wireguard',  label: 'WireGuard',   icon: 'wireguard',      color: '#88171A', category: 'networking' },
  { match: 'cron',       label: 'Cron',        icon: 'linux',          color: '#FCC624', category: 'system' },
  { match: 'systemd-resolved', label: 'DNS Resolver', icon: 'linux',   color: '#FCC624', category: 'networking' },
  { match: 'gdm',        label: 'GDM',         icon: 'gnome',          color: '#4A86CF', category: 'desktop' },
  { match: 'lightdm',    label: 'LightDM',     icon: 'linux',          color: '#FCC624', category: 'desktop' },
  { match: 'pulseaudio', label: 'PulseAudio',  icon: 'pulseaudio',     color: '#F07D00', category: 'desktop' },
  { match: 'pipewire',   label: 'PipeWire',    icon: 'linux',          color: '#FCC624', category: 'desktop' },
  { match: 'smbd',       label: 'Samba',       icon: 'samba',          color: '#CC0000', category: 'fileshare' },
  { match: 'nmbd',       label: 'Samba',       icon: 'samba',          color: '#CC0000', category: 'fileshare' },
  { match: 'vsftpd',     label: 'vsftpd',      icon: 'linux',          color: '#FCC624', category: 'fileshare' },
  { match: 'postfix',    label: 'Postfix',     icon: 'linux',          color: '#FCC624', category: 'system' },
  { match: 'fail2ban',   label: 'Fail2ban',    icon: 'linux',          color: '#FCC624', category: 'security' },
  { match: 'elasticsearch', label: 'Elasticsearch', icon: 'elasticsearch', color: '#005571', category: 'database' },
  { match: 'kibana',     label: 'Kibana',      icon: 'kibana',         color: '#005571', category: 'monitoring' },
  { match: 'grafana',    label: 'Grafana',     icon: 'grafana',        color: '#F46800', category: 'monitoring' },
  { match: 'prometheus', label: 'Prometheus',  icon: 'prometheus',     color: '#E6522C', category: 'monitoring' },
  { match: 'jenkins',    label: 'Jenkins',     icon: 'jenkins',        color: '#D24939', category: 'cicd' },
  { match: 'gitlab',     label: 'GitLab',      icon: 'gitlab',         color: '#FC6D26', category: 'cicd' },
];

function matchKnown(name: string): KnownService | undefined {
  const lower = name.toLowerCase();
  return KNOWN_SERVICES.find(
    (k) => lower.includes(k.match.toLowerCase()) || (k.match2 && lower.includes(k.match2.toLowerCase()))
  );
}

function simpleIconUrl(slug: string) {
  return `https://cdn.jsdelivr.net/npm/simple-icons@latest/icons/${slug}.svg`;
}

// ---------------------------------------------------------------------------
// Component
// ---------------------------------------------------------------------------

const ServicesMonitoring = () => {
  const privilegedAvailable = usePrivilegedAvailable();
  const [activeTab, setActiveTab] = useState<Tab>('services');

  const [services, setServices] = useState<ServiceInfo[]>([]);
  const [servicesLoading, setServicesLoading] = useState(false);
  const [servicesError, setServicesError] = useState<string | null>(null);
  const [startupError, setStartupError] = useState<string | null>(null);
  const [stateFilter, setStateFilter] = useState<StateFilter>('all');
  const [categoryFilter, setCategoryFilter] = useState<ServiceCategory | 'all'>('all');

  const [processes, setProcesses] = useState<ProcessInfo[]>([]);
  const [processesLoading, setProcessesLoading] = useState(false);
  const [processesError, setProcessesError] = useState<string | null>(null);

  useEffect(() => {
    if (activeTab === 'services') loadServices();
    if (activeTab === 'processes') loadProcesses();
  }, [activeTab]);

  const loadServices = async () => {
    setServicesLoading(true);
    setServicesError(null);
    try {
      setServices(await getServices());
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      setServicesError(msg.includes('tool_unavailable') ? 'systemctl is not available.' : msg);
    } finally {
      setServicesLoading(false);
    }
  };

  const loadProcesses = async () => {
    setProcessesLoading(true);
    setProcessesError(null);
    try {
      setProcesses(await getProcesses());
    } catch (e: unknown) {
      setProcessesError(e instanceof Error ? e.message : String(e));
    } finally {
      setProcessesLoading(false);
    }
  };

  const handleToggleStartup = async (name: string, currentEnabled: boolean) => {
    setStartupError(null);
    try {
      await setServiceStartup(name, !currentEnabled);
      setServices((prev) =>
        prev.map((s) => s.name === name ? { ...s, enabledAtStartup: !currentEnabled } : s)
      );
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      setStartupError(msg);
    }
  };

  const featuredServices = useMemo(() => {
    const seen = new Set<string>();
    return services.filter((s) => {
      const known = matchKnown(s.name);
      if (!known) return false;
      if (seen.has(known.label)) return false;
      seen.add(known.label);
      return true;
    });
  }, [services]);

  const activeCategories = useMemo(() => {
    const cats = new Set(featuredServices.map((s) => matchKnown(s.name)!.category));
    return Array.from(cats);
  }, [featuredServices]);

  const groupedFeatured = useMemo(() => {
    const filtered = categoryFilter === 'all'
      ? featuredServices
      : featuredServices.filter((s) => matchKnown(s.name)!.category === categoryFilter);
    const groups = new Map<ServiceCategory, ServiceInfo[]>();
    for (const s of filtered) {
      const cat = matchKnown(s.name)!.category;
      if (!groups.has(cat)) groups.set(cat, []);
      groups.get(cat)!.push(s);
    }
    return groups;
  }, [featuredServices, categoryFilter]);

  const filteredServices = useMemo(() => {
    const regular = services.filter((s) => !matchKnown(s.name));
    if (stateFilter === 'all') return regular;
    if (stateFilter === 'active') return regular.filter((s) => s.activeState === 'active');
    return regular.filter((s) => s.activeState !== 'active');
  }, [services, stateFilter]);

  const tabs: { id: Tab; label: string }[] = [
    { id: 'services', label: 'Services' },
    { id: 'processes', label: 'Processes' },
  ];

  return (
    <div style={{ padding: '24px', color: '#e2e8f0' }}>
      <h2 style={{ margin: '0 0 20px', fontSize: '20px', fontWeight: 600 }}>Services & Processes</h2>

      {/* Tab header */}
      <div style={{ display: 'flex', gap: '4px', marginBottom: '24px', borderBottom: '1px solid #2d3748' }}>
        {tabs.map((t) => (
          <button
            key={t.id}
            onClick={() => setActiveTab(t.id)}
            style={{
              padding: '8px 20px', background: 'none', border: 'none',
              borderBottom: activeTab === t.id ? '2px solid #6366f1' : '2px solid transparent',
              color: activeTab === t.id ? '#6366f1' : '#94a3b8',
              cursor: 'pointer', fontSize: '14px',
              fontWeight: activeTab === t.id ? 600 : 400, marginBottom: '-1px',
            }}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* ── Services Tab ── */}
      {activeTab === 'services' && (
        <div>
          {servicesLoading && <div style={{ color: '#94a3b8', fontSize: '14px' }}>Loading services…</div>}
          {servicesError && <ErrorBox msg={servicesError} />}
          {startupError && <ErrorBox msg={`Startup change failed: ${startupError}`} />}

          {!servicesLoading && !servicesError && (
            <>
              {/* Category filter bar */}
              {featuredServices.length > 0 && (
                <div style={{ display: 'flex', gap: '6px', marginBottom: '16px', flexWrap: 'wrap' }}>
                  {['all', ...activeCategories].map((cat) => (
                    <button
                      key={cat}
                      onClick={() => setCategoryFilter(cat as ServiceCategory | 'all')}
                      style={{
                        padding: '5px 14px', borderRadius: '20px', border: 'none', cursor: 'pointer',
                        fontSize: '12px', fontWeight: 500,
                        background: categoryFilter === cat ? '#6366f1' : '#1e2535',
                        color: categoryFilter === cat ? '#fff' : '#94a3b8',
                      }}
                    >
                      {cat === 'all' ? 'All' : CATEGORY_LABELS[cat as ServiceCategory]}
                    </button>
                  ))}
                </div>
              )}

              {/* Grouped featured services */}
              {featuredServices.length > 0 && Array.from(groupedFeatured.entries()).map(([cat, svcs]) => (
                <div key={cat} style={{ marginBottom: '28px' }}>
                  <div style={{ fontSize: '12px', color: '#94a3b8', textTransform: 'uppercase', letterSpacing: '0.06em', marginBottom: '12px' }}>
                    {CATEGORY_LABELS[cat]} ({svcs.length})
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '12px' }}>
                    {svcs.map((s) => (
                      <FeaturedCard key={s.name} service={s} disabled={!privilegedAvailable} onToggleStartup={handleToggleStartup} />
                    ))}
                  </div>
                </div>
              ))}

              {/* State filter bar */}
              <div style={{ display: 'flex', gap: '6px', marginBottom: '14px' }}>
                {(['all', 'active', 'inactive'] as StateFilter[]).map((f) => (
                  <button
                    key={f}
                    onClick={() => setStateFilter(f)}
                    style={{
                      padding: '5px 14px', borderRadius: '20px', border: 'none', cursor: 'pointer',
                      fontSize: '12px', fontWeight: 500,
                      background: stateFilter === f ? '#6366f1' : '#1e2535',
                      color: stateFilter === f ? '#fff' : '#94a3b8',
                    }}
                  >
                    {f.charAt(0).toUpperCase() + f.slice(1)}
                  </button>
                ))}
                <span style={{ marginLeft: 'auto', fontSize: '12px', color: '#4b5563', alignSelf: 'center' }}>
                  {filteredServices.length} services
                </span>
              </div>

              {/* Regular services table */}
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
                <thead>
                  <tr style={{ borderBottom: '1px solid #2d3748', color: '#94a3b8' }}>
                    <th style={{ textAlign: 'left', padding: '8px 12px' }}>Name</th>
                    <th style={{ textAlign: 'left', padding: '8px 12px' }}>Description</th>
                    <th style={{ textAlign: 'left', padding: '8px 12px' }}>State</th>
                    <th style={{ textAlign: 'left', padding: '8px 12px' }}>Startup</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredServices.map((s) => (
                    <tr key={s.name} style={{ borderBottom: '1px solid #1e2535' }}>
                      <td style={{ padding: '8px 12px', fontFamily: 'monospace', fontSize: '12px' }}>{s.name}</td>
                      <td style={{ padding: '8px 12px', color: '#94a3b8', maxWidth: '300px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{s.description}</td>
                      <td style={{ padding: '8px 12px' }}>
                        <StateBadge active={s.activeState} sub={s.subState} />
                      </td>
                      <td style={{ padding: '8px 12px' }}>
                        <Toggle enabled={s.enabledAtStartup} disabled={!privilegedAvailable} onChange={() => handleToggleStartup(s.name, s.enabledAtStartup)} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          )}
        </div>
      )}

      {/* ── Processes Tab ── */}
      {activeTab === 'processes' && (
        <div>
          {processesLoading && <div style={{ color: '#94a3b8', fontSize: '14px' }}>Loading processes…</div>}
          {processesError && <ErrorBox msg={processesError} />}
          {!processesLoading && !processesError && (
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
              <thead>
                <tr style={{ borderBottom: '1px solid #2d3748', color: '#94a3b8' }}>
                  <th style={{ textAlign: 'left', padding: '8px 12px' }}>PID</th>
                  <th style={{ textAlign: 'left', padding: '8px 12px' }}>Name</th>
                  <th style={{ textAlign: 'left', padding: '8px 12px' }}>CPU%</th>
                  <th style={{ textAlign: 'left', padding: '8px 12px' }}>Memory</th>
                  <th style={{ textAlign: 'left', padding: '8px 12px' }}>Command</th>
                </tr>
              </thead>
              <tbody>
                {processes.map((p) => (
                  <tr key={p.pid} style={{ borderBottom: '1px solid #1e2535', background: p.suspicious ? 'rgba(239,68,68,0.05)' : 'transparent' }}>
                    <td style={{ padding: '8px 12px', color: '#94a3b8', fontFamily: 'monospace' }}>{p.pid}</td>
                    <td style={{ padding: '8px 12px', fontFamily: 'monospace' }}>
                      {p.name}
                      {p.suspicious && (
                        <span style={{ marginLeft: '6px', padding: '1px 6px', background: '#3b1f1f', border: '1px solid #ef4444', borderRadius: '4px', fontSize: '10px', color: '#ef4444', fontFamily: 'sans-serif' }}>
                          suspicious
                        </span>
                      )}
                    </td>
                    <td style={{ padding: '8px 12px', color: p.cpuPercent > 50 ? '#f97316' : '#e2e8f0' }}>{p.cpuPercent.toFixed(1)}%</td>
                    <td style={{ padding: '8px 12px', color: '#94a3b8' }}>{formatBytes(p.memoryRss)}</td>
                    <td style={{ padding: '8px 12px', fontFamily: 'monospace', fontSize: '11px', color: '#64748b', maxWidth: '260px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {p.cmdline || '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
    </div>
  );
};

// ---------------------------------------------------------------------------
// Featured service card — square logo + name + state dot
// ---------------------------------------------------------------------------
const FeaturedCard = ({
  service,
  disabled,
  onToggleStartup,
}: {
  service: ServiceInfo;
  disabled: boolean;
  onToggleStartup: (name: string, current: boolean) => void;
}) => {
  const known = matchKnown(service.name)!;
  const isRunning = service.activeState === 'active' && service.subState === 'running';
  const dotColor = isRunning ? '#22c55e' : service.activeState === 'failed' ? '#ef4444' : '#4b5563';

  return (
    <div
      style={{
        width: '96px',
        background: '#1e2535',
        borderRadius: '12px',
        padding: '14px 8px 10px',
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        gap: '8px',
        border: '1px solid #2d3748',
        position: 'relative',
      }}
    >
      {/* State dot */}
      <span
        title={`${service.activeState}/${service.subState}`}
        style={{
          position: 'absolute', top: '8px', right: '8px',
          width: '7px', height: '7px', borderRadius: '50%',
          background: dotColor,
        }}
      />

      {/* Logo */}
      <div
        style={{
          width: '52px', height: '52px', borderRadius: '10px',
          background: `${known.color}18`,
          border: `1px solid ${known.color}44`,
          display: 'flex', alignItems: 'center', justifyContent: 'center',
          overflow: 'hidden',
        }}
      >
        <img
          src={simpleIconUrl(known.icon)}
          alt={known.label}
          width={30}
          height={30}
          style={{ filter: `invert(1) sepia(1) saturate(5) hue-rotate(${hueFromHex(known.color)}deg)`, opacity: 0.9 }}
          onError={(e) => {
            // fallback: show first letter
            (e.currentTarget as HTMLImageElement).style.display = 'none';
            const parent = e.currentTarget.parentElement;
            if (parent && !parent.querySelector('.fallback-letter')) {
              const span = document.createElement('span');
              span.className = 'fallback-letter';
              span.textContent = known.label[0].toUpperCase();
              span.style.cssText = `font-size:22px;font-weight:700;color:${known.color}`;
              parent.appendChild(span);
            }
          }}
        />
      </div>

      {/* Name */}
      <span style={{ fontSize: '11px', fontWeight: 600, color: '#cbd5e1', textAlign: 'center', lineHeight: 1.2 }}>
        {known.label}
      </span>

      {/* Startup toggle */}
      <button
        onClick={() => onToggleStartup(service.name, service.enabledAtStartup)}
        disabled={disabled}
        title={disabled ? 'The privileged service is unavailable' : service.enabledAtStartup ? 'Disable at startup' : 'Enable at startup'}
        style={{
          width: '30px', height: '16px', borderRadius: '8px',
          background: service.enabledAtStartup ? '#6366f1' : '#374151',
          border: 'none', cursor: disabled ? 'not-allowed' : 'pointer', position: 'relative',
          opacity: disabled ? 0.5 : 1,
        }}
      >
        <span style={{
          position: 'absolute', top: '2px',
          left: service.enabledAtStartup ? '15px' : '2px',
          width: '12px', height: '12px', borderRadius: '50%',
          background: '#fff', transition: 'left 0.15s',
        }} />
      </button>
    </div>
  );
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** Very rough hue rotation so the white SVG tints toward the brand color */
function hueFromHex(hex: string): number {
  const r = parseInt(hex.slice(1, 3), 16);
  const g = parseInt(hex.slice(3, 5), 16);
  const b = parseInt(hex.slice(5, 7), 16);
  // atan2-based hue in degrees
  const hue = Math.round(Math.atan2(Math.sqrt(3) * (g - b), 2 * r - g - b) * (180 / Math.PI));
  return (hue + 360) % 360;
}

const ErrorBox = ({ msg }: { msg: string }) => (
  <div style={{ padding: '10px 14px', background: '#3b1f1f', border: '1px solid #ef4444', borderRadius: '6px', color: '#ef4444', fontSize: '13px', marginBottom: '12px' }}>
    {msg}
  </div>
);

const StateBadge = ({ active, sub }: { active: string; sub: string }) => {
  const isRunning = active === 'active' && sub === 'running';
  const color = isRunning ? '#22c55e' : active === 'failed' ? '#ef4444' : '#94a3b8';
  const bg = isRunning ? '#1a2e1a' : active === 'failed' ? '#3b1f1f' : '#1e2535';
  return (
    <span style={{ padding: '2px 8px', background: bg, border: `1px solid ${color}`, borderRadius: '4px', fontSize: '11px', color }}>
      {active}/{sub}
    </span>
  );
};

const Toggle = ({ enabled, disabled = false, onChange }: { enabled: boolean; disabled?: boolean; onChange: () => void }) => (
  <button
    onClick={onChange}
    disabled={disabled}
    title={disabled ? 'The privileged service is unavailable' : undefined}
    style={{
      width: '36px', height: '20px', borderRadius: '10px',
      background: enabled ? '#6366f1' : '#374151',
      border: 'none', cursor: disabled ? 'not-allowed' : 'pointer', position: 'relative', transition: 'background 0.2s',
      opacity: disabled ? 0.5 : 1,
    }}
  >
    <span style={{
      position: 'absolute', top: '3px', left: enabled ? '18px' : '3px',
      width: '14px', height: '14px', borderRadius: '50%', background: '#fff', transition: 'left 0.2s',
    }} />
  </button>
);

function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export default ServicesMonitoring;
