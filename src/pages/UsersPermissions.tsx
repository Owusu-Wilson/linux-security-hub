import { useState, useEffect } from 'react';
import { getSystemUsers, runPermissionAudit } from '../hooks/useBackend';
import type { SystemUser, PermissionRisk } from '../types';

type Tab = 'users' | 'permissions';
type StatusFilter = 'all' | 'active' | 'inactive';

const UsersPermissions = () => {
  const [activeTab, setActiveTab] = useState<Tab>('users');

  // Users state
  const [users, setUsers] = useState<SystemUser[]>([]);
  const [usersLoading, setUsersLoading] = useState(false);
  const [usersError, setUsersError] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('active');

  const filteredUsers = users
    .filter((u) => statusFilter === 'all' || (statusFilter === 'active') === !u.inactive)
    .sort((a, b) => Number(a.inactive) - Number(b.inactive));

  // Permissions state
  const [risks, setRisks] = useState<PermissionRisk[]>([]);
  const [auditLoading, setAuditLoading] = useState(false);
  const [auditError, setAuditError] = useState<string | null>(null);

  useEffect(() => {
    if (activeTab === 'users') loadUsers();
    if (activeTab === 'permissions') loadAudit();
  }, [activeTab]);

  const loadUsers = async () => {
    setUsersLoading(true);
    setUsersError(null);
    try {
      setUsers(await getSystemUsers());
    } catch (e: unknown) {
      setUsersError(e instanceof Error ? e.message : String(e));
    } finally {
      setUsersLoading(false);
    }
  };

  const loadAudit = async () => {
    setAuditLoading(true);
    setAuditError(null);
    try {
      setRisks(await runPermissionAudit());
    } catch (e: unknown) {
      setAuditError(e instanceof Error ? e.message : String(e));
    } finally {
      setAuditLoading(false);
    }
  };

  const worldWritable = risks.filter((r) => r.riskType === 'world-writable');
  const suid = risks.filter((r) => r.riskType === 'suid');
  const sgid = risks.filter((r) => r.riskType === 'sgid');

  const tabs: { id: Tab; label: string }[] = [
    { id: 'users', label: 'System Users' },
    { id: 'permissions', label: 'Permission Audit' },
  ];

  return (
    <div style={{ padding: '24px', color: '#e2e8f0' }}>
      <h2 style={{ margin: '0 0 20px', fontSize: '20px', fontWeight: 600 }}>Users & Permissions</h2>

      {/* Tab header */}
      <div style={{ display: 'flex', gap: '4px', marginBottom: '24px', borderBottom: '1px solid #2d3748' }}>
        {tabs.map((t) => (
          <button
            key={t.id}
            onClick={() => setActiveTab(t.id)}
            style={{
              padding: '8px 20px',
              background: 'none',
              border: 'none',
              borderBottom: activeTab === t.id ? '2px solid #6366f1' : '2px solid transparent',
              color: activeTab === t.id ? '#6366f1' : '#94a3b8',
              cursor: 'pointer',
              fontSize: '14px',
              fontWeight: activeTab === t.id ? 600 : 400,
              marginBottom: '-1px',
            }}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* Users Tab */}
      {activeTab === 'users' && (
        <div>
          {usersLoading && <div style={{ color: '#94a3b8', fontSize: '14px' }}>Loading users…</div>}
          {usersError && <ErrorBox msg={usersError} />}
          {!usersLoading && !usersError && (
            <div>
              {/* Filter bar */}
              <div style={{ display: 'flex', gap: '8px', marginBottom: '16px' }}>
                {(['all', 'active', 'inactive'] as const).map((f) => (
                  <button
                    key={f}
                    onClick={() => setStatusFilter(f)}
                    style={{
                      padding: '6px 16px',
                      background: statusFilter === f ? '#6366f1' : '#1e2535',
                      border: statusFilter === f ? '1px solid #6366f1' : '1px solid #2d3748',
                      borderRadius: '6px',
                      color: statusFilter === f ? '#fff' : '#94a3b8',
                      cursor: 'pointer',
                      fontSize: '13px',
                      fontWeight: statusFilter === f ? 600 : 400,
                    }}
                  >
                    {f === 'all' ? 'All' : f === 'active' ? 'Active' : 'Inactive'}
                  </button>
                ))}
                <div style={{ flex: 1 }} />
                <span style={{ fontSize: '12px', color: '#6b7280', alignSelf: 'center' }}>
                  {filteredUsers.length} / {users.length} users
                </span>
              </div>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
                <thead>
                  <tr style={{ borderBottom: '1px solid #2d3748', color: '#94a3b8' }}>
                    <th style={{ textAlign: 'left', padding: '8px 12px' }}>Username</th>
                    <th style={{ textAlign: 'left', padding: '8px 12px' }}>UID</th>
                    <th style={{ textAlign: 'left', padding: '8px 12px' }}>Shell</th>
                    <th style={{ textAlign: 'left', padding: '8px 12px' }}>Status</th>
                    <th style={{ textAlign: 'left', padding: '8px 12px' }}>Last Login</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredUsers.map((u) => (
                  <tr key={u.username} style={{ borderBottom: '1px solid #1e2535' }}>
                    <td style={{ padding: '8px 12px', fontFamily: 'monospace' }}>
                      {u.username}
                      {u.isAdmin && (
                        <span style={{ marginLeft: '6px', padding: '1px 6px', background: '#3730a3', borderRadius: '4px', fontSize: '10px', color: '#a5b4fc', fontFamily: 'sans-serif' }}>
                          admin
                        </span>
                      )}
                    </td>
                    <td style={{ padding: '8px 12px', color: '#94a3b8' }}>{u.uid}</td>
                    <td style={{ padding: '8px 12px', fontFamily: 'monospace', color: '#94a3b8', fontSize: '12px' }}>{u.shell}</td>
                    <td style={{ padding: '8px 12px' }}>
                      {u.inactive ? (
                        <span style={{ padding: '2px 8px', background: '#1e2535', border: '1px solid #4b5563', borderRadius: '4px', fontSize: '11px', color: '#6b7280' }}>inactive</span>
                      ) : (
                        <span style={{ padding: '2px 8px', background: '#1a2e1a', border: '1px solid #22c55e', borderRadius: '4px', fontSize: '11px', color: '#22c55e' }}>active</span>
                      )}
                    </td>
                    <td style={{ padding: '8px 12px', color: '#94a3b8', fontSize: '12px' }}>{u.lastLogin ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            </div>
          )}
        </div>
      )}

      {/* Permission Audit Tab */}
      {activeTab === 'permissions' && (
        <div>
          {auditLoading && <div style={{ color: '#94a3b8', fontSize: '14px' }}>Running audit… this may take a moment.</div>}
          {auditError && <ErrorBox msg={auditError} />}
          {!auditLoading && !auditError && (
            <div>
              <RiskSection title="World-Writable Files" items={worldWritable} color="#ef4444" />
              <RiskSection title="SUID Files" items={suid} color="#f97316" />
              <RiskSection title="SGID Files" items={sgid} color="#eab308" />
              {risks.length === 0 && (
                <div style={{ padding: '16px', background: '#1a2e1a', border: '1px solid #22c55e', borderRadius: '6px', color: '#22c55e', fontSize: '14px' }}>
                  No permission risks found.
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
};

const ErrorBox = ({ msg }: { msg: string }) => (
  <div style={{ padding: '10px 14px', background: '#3b1f1f', border: '1px solid #ef4444', borderRadius: '6px', color: '#ef4444', fontSize: '13px', marginBottom: '12px' }}>
    {msg}
  </div>
);

const RiskSection = ({ title, items, color }: { title: string; items: PermissionRisk[]; color: string }) => {
  if (items.length === 0) return null;
  return (
    <div style={{ marginBottom: '20px' }}>
      <div style={{ fontSize: '13px', fontWeight: 600, color, marginBottom: '8px' }}>
        {title} ({items.length})
      </div>
      <div style={{ background: '#1e2535', borderRadius: '6px', padding: '8px 12px', maxHeight: '200px', overflowY: 'auto' }}>
        {items.map((r, i) => (
          <div key={i} style={{ display: 'flex', gap: '16px', padding: '4px 0', borderBottom: i < items.length - 1 ? '1px solid #2d3748' : 'none' }}>
            <span style={{ fontFamily: 'monospace', fontSize: '12px', color: '#cbd5e1', flex: 1 }}>{r.path}</span>
            <span style={{ fontFamily: 'monospace', fontSize: '12px', color: '#94a3b8' }}>{r.permissions}</span>
          </div>
        ))}
      </div>
    </div>
  );
};

export default UsersPermissions;
