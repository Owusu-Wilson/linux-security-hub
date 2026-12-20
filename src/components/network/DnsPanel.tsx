import { useState, useCallback } from 'react';
import {
  Plus, Trash2, Download, Filter,
  ShieldCheck, Ban, Play, Pause,
} from 'lucide-react';
import type { DnsBlockEntry, DnsBlockStats } from '../../types';

interface Props {
  dnsBlockList: DnsBlockEntry[];
  dnsStats: DnsBlockStats | null;
  dnsNeedsSetup: boolean;
  privilegedAvailable: boolean;
  onSetup: () => void;
  onAdd: (domain: string, category: string) => Promise<void>;
  onRemove: (domain: string) => Promise<void>;
  onSetEntryEnabled: (domain: string, enabled: boolean) => Promise<boolean>;
  onSetEntriesEnabled: (domains: string[], enabled: boolean) => Promise<boolean>;
  onToggleCategory: (category: string, enabled: boolean) => Promise<void>;
  onImport: () => Promise<void>;
}

const CATEGORIES = ['all', 'ads', 'malware', 'tracking', 'social', 'nsfw', 'custom'] as const;

const DnsPanel = ({
  dnsBlockList, dnsStats, dnsNeedsSetup, privilegedAvailable,
  onSetup, onAdd, onRemove, onSetEntryEnabled, onSetEntriesEnabled,
  onToggleCategory, onImport,
}: Props) => {
  const [adding, setAdding] = useState(false);
  const [toggling, setToggling] = useState<string | null>(null);
  const [newDomain, setNewDomain] = useState('');
  const [newCategory, setNewCategory] = useState('custom');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [bulkProcessing, setBulkProcessing] = useState(false);
  const [rowBusy, setRowBusy] = useState<string | null>(null);

  // Filtering stays client-side so that pausing/resuming an entry never swaps
  // the table back to the full list while a category tab is active.
  const visibleEntries =
    categoryFilter === 'all'
      ? dnsBlockList
      : dnsBlockList.filter((e) => e.category === categoryFilter);

  const allSelected =
    visibleEntries.length > 0 && visibleEntries.every((e) => selected.has(e.domain));

  const handleSelectAll = () => {
    if (allSelected) {
      setSelected(new Set());
    } else {
      setSelected(new Set(visibleEntries.map((e) => e.domain)));
    }
  };

  const handleSelectOne = (domain: string) => {
    const next = new Set(selected);
    if (next.has(domain)) {
      next.delete(domain);
    } else {
      next.add(domain);
    }
    setSelected(next);
  };

  const clearSelection = useCallback(() => setSelected(new Set()), []);

  const handleBulkDelete = async () => {
    setBulkProcessing(true);
    try {
      for (const domain of selected) {
        await onRemove(domain);
      }
      clearSelection();
    } finally {
      setBulkProcessing(false);
    }
  };

  // One system apply for the whole selection; keep the selection on failure so
  // the user can see the error and retry instead of losing what they picked.
  const handleBulkPause = async () => {
    setBulkProcessing(true);
    try {
      if (await onSetEntriesEnabled([...selected], false)) clearSelection();
    } finally {
      setBulkProcessing(false);
    }
  };

  const handleBulkResume = async () => {
    setBulkProcessing(true);
    try {
      if (await onSetEntriesEnabled([...selected], true)) clearSelection();
    } finally {
      setBulkProcessing(false);
    }
  };

  const handleRowToggle = async (entry: DnsBlockEntry) => {
    setRowBusy(entry.domain);
    try {
      await onSetEntryEnabled(entry.domain, !entry.enabled);
    } finally {
      setRowBusy(null);
    }
  };

  const handleAdd = async () => {
    const domain = newDomain.trim();
    if (!domain) return;
    setAdding(true);
    try {
      await onAdd(domain, newCategory);
      setNewDomain('');
    } finally {
      setAdding(false);
    }
  };

  const handleToggleCategory = async (cat: string, enabled: boolean) => {
    setToggling(cat);
    try {
      await onToggleCategory(cat, enabled);
    } finally {
      setToggling(null);
    }
  };

  const handleFilterChange = (cat: string) => {
    setCategoryFilter(cat);
    setSelected(new Set());
  };

  return (
    <section className="net-section">
      {dnsNeedsSetup && (
        <div className="net-dns-onboarding">
          <div className="net-dns-onboarding-icon">
            <ShieldCheck size={24} />
          </div>
          <div className="net-dns-onboarding-body">
            <h3 className="net-dns-onboarding-title">
              {privilegedAvailable ? 'Set Up DNS Blocking' : 'DNS Blocking Unavailable'}
            </h3>
            <p className="net-dns-onboarding-text">
              {dnsStats?.unavailableReason
                ? `The privileged service could not confirm access to /etc/hosts (${dnsStats.unavailableReason}). An administrator must install or start linux-security-hub.service and enroll this account.`
                : 'DNS blocking updates only the application-managed block in /etc/hosts through the privileged service. Enable it to seed the default blocklist and apply the managed entries.'}
            </p>
          </div>
          <button
            className="net-btn-primary"
            onClick={onSetup}
            disabled={adding || !privilegedAvailable}
            title={!privilegedAvailable ? 'The privileged service is unavailable' : undefined}
          >
            <ShieldCheck size={14} />
            {adding ? 'Setting up...' : privilegedAvailable ? 'Enable DNS Blocking' : 'Service Unavailable'}
          </button>
        </div>
      )}

      <div className="net-section-header">
        <h2 className="net-section-title">DNS Block</h2>
        <div className="net-dns-meta">
          {dnsStats && (
            <span className="net-dns-mode net-dns-mode--hosts">
              <ShieldCheck size={14} /> /etc/hosts
            </span>
          )}
          <span className="net-badge">{dnsStats?.totalBlocked ?? dnsBlockList.length}</span>
        </div>
      </div>

      {dnsStats && dnsStats.categories.length > 0 && (
        <div className="net-dns-categories">
          {dnsStats.categories.map((cat) => (
            <div key={cat.id} className={`net-dns-cat-card${cat.enabled ? ' net-dns-cat-card--active' : ''}`}>
              <div className="net-dns-cat-header">
                <span className="net-dns-cat-name">{cat.name}</span>
                <span className="net-dns-cat-count">{cat.count}</span>
              </div>
              <span className="net-dns-cat-desc">{cat.description}</span>
              <button
                className={`net-toggle net-toggle--small ${cat.enabled ? 'net-toggle--on' : 'net-toggle--off'}`}
                onClick={() => handleToggleCategory(cat.id, !cat.enabled)}
                disabled={toggling === cat.id || !privilegedAvailable}
                aria-pressed={cat.enabled}
                title={cat.enabled ? 'Disable category' : 'Enable category'}
              >
                <span className="net-toggle-thumb" />
              </button>
            </div>
          ))}
        </div>
      )}

      <div className="net-dns-actions">
        <div className="net-dns-add">
          <input
            className="net-input"
            type="text"
            placeholder="Enter domain to block (e.g. ads.example.com)"
            value={newDomain}
            onChange={(e) => setNewDomain(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && handleAdd()}
            disabled={adding || !privilegedAvailable}
            aria-label="Domain to block"
          />
          <select
            className="net-select"
            value={newCategory}
            onChange={(e) => setNewCategory(e.target.value)}
            disabled={adding || !privilegedAvailable}
            aria-label="Category"
          >
            <option value="custom">Custom</option>
            <option value="ads">Ads</option>
            <option value="malware">Malware</option>
            <option value="tracking">Tracking</option>
            <option value="social">Social</option>
            <option value="nsfw">NSFW</option>
          </select>
          <button
            className="net-btn-primary"
            onClick={handleAdd}
            disabled={adding || !privilegedAvailable || !newDomain.trim()}
          >
            <Plus size={14} />
            Add
          </button>
        </div>
        <div className="net-dns-import">
          <button
            className="net-btn-secondary"
            onClick={onImport}
            disabled={adding || !privilegedAvailable}
            title={privilegedAvailable ? 'Import built-in curated blocklists' : 'The privileged service is unavailable'}
          >
            <Download size={14} />
            Import Blocklists
          </button>
        </div>
      </div>

      {/* Bulk action bar */}
      {selected.size > 0 && (
        <div
          style={{
            display: 'flex', alignItems: 'center', gap: 12,
            padding: '8px 12px', marginBottom: 8,
            background: 'var(--color-surface-2)', borderRadius: 6,
            fontSize: 13,
          }}
        >
          <span style={{ color: 'var(--color-secondary)' }}>
            {selected.size} selected
          </span>
          <button
            className="net-btn-primary"
            onClick={handleBulkDelete}
            disabled={bulkProcessing || !privilegedAvailable}
            style={{ background: '#991b1b', borderColor: '#991b1b' }}
          >
            <Trash2 size={13} />
            Delete
          </button>
          <button
            className="net-btn-secondary"
            onClick={handleBulkPause}
            disabled={bulkProcessing || !privilegedAvailable}
          >
            <Pause size={13} />
            Pause
          </button>
          <button
            className="net-btn-secondary"
            onClick={handleBulkResume}
            disabled={bulkProcessing || !privilegedAvailable}
          >
            <Play size={13} />
            Resume
          </button>
          <button
            style={{
              marginLeft: 'auto', background: 'none', border: 'none',
              cursor: 'pointer', color: 'var(--color-muted)', fontSize: 13,
            }}
            onClick={clearSelection}
            disabled={bulkProcessing}
          >
            Clear
          </button>
        </div>
      )}

      <div className="net-dns-filter">
        <Filter size={14} className="net-dns-filter-icon" />
        <div className="net-dns-filter-tabs">
          {CATEGORIES.map((cat) => (
            <button
              key={cat}
              className={`net-dns-filter-tab${categoryFilter === cat ? ' net-dns-filter-tab--active' : ''}`}
              onClick={() => handleFilterChange(cat)}
            >
              {cat === 'all' ? 'All' : cat.charAt(0).toUpperCase() + cat.slice(1)}
            </button>
          ))}
        </div>
      </div>

      <div className="net-table-wrap">
        <table className="net-table">
          <thead>
            <tr>
              <th style={{ width: 36, padding: '8px 4px 8px 12px' }}>
                <input
                  type="checkbox"
                  checked={allSelected}
                  onChange={handleSelectAll}
                  style={{ cursor: 'pointer' }}
                  aria-label="Select all"
                />
              </th>
              <th>Domain</th>
              <th>Category</th>
              <th>Source</th>
              <th>Added</th>
              <th style={{ width: 48 }}></th>
            </tr>
          </thead>
          <tbody>
            {visibleEntries.length === 0 ? (
              <tr><td colSpan={6} className="net-empty">
                {dnsStats && dnsStats.totalBlocked === 0
                  ? 'No blocked domains. Import a blocklist to get started.'
                  : 'No domains in this category.'}
              </td></tr>
            ) : visibleEntries.map((entry) => (
              <tr
                key={entry.domain}
                className={!entry.enabled ? 'net-row-disabled' : ''}
                style={{ cursor: 'pointer' }}
                onClick={() => handleSelectOne(entry.domain)}
              >
                <td style={{ padding: '8px 4px 8px 12px', width: 36 }} onClick={(e) => e.stopPropagation()}>
                  <input
                    type="checkbox"
                    checked={selected.has(entry.domain)}
                    onChange={() => handleSelectOne(entry.domain)}
                    style={{ cursor: 'pointer' }}
                    aria-label={`Select ${entry.domain}`}
                  />
                </td>
                <td className="net-mono">
                  {!entry.enabled && <Ban size={12} style={{ marginRight: 4, opacity: 0.5 }} />}
                  {entry.domain}
                </td>
                <td>
                  <span className={`net-proto-badge net-proto-badge--${entry.category}`}>
                    {entry.category}
                  </span>
                </td>
                <td className="net-muted">{entry.source}</td>
                <td className="net-muted">
                  {entry.addedAt ? new Date(entry.addedAt).toLocaleDateString() : '—'}
                </td>
                <td onClick={(e) => e.stopPropagation()} style={{ whiteSpace: 'nowrap' }}>
                  <button
                    className="net-icon-btn"
                    onClick={() => handleRowToggle(entry)}
                    title={entry.enabled ? `Pause ${entry.domain}` : `Resume ${entry.domain}`}
                    aria-label={entry.enabled ? `Pause ${entry.domain}` : `Resume ${entry.domain}`}
                    disabled={!privilegedAvailable || rowBusy === entry.domain}
                  >
                    {entry.enabled ? <Pause size={14} /> : <Play size={14} />}
                  </button>
                  <button
                    className="net-icon-btn net-icon-btn--danger"
                    onClick={() => onRemove(entry.domain)}
                    title={`Remove ${entry.domain}`}
                    aria-label={`Remove ${entry.domain}`}
                    disabled={!privilegedAvailable}
                  >
                    <Trash2 size={14} />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
};

export default DnsPanel;
