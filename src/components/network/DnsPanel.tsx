import { useState } from 'react';
import {
  Plus, Trash2, Download, Filter,
  ShieldCheck, ShieldAlert, Ban,
} from 'lucide-react';
import type { DnsBlockEntry, DnsBlockStats } from '../../types';

interface Props {
  dnsBlockList: DnsBlockEntry[];
  dnsStats: DnsBlockStats | null;
  dnsNeedsSetup: boolean;
  onSetup: () => void;
  onAdd: (domain: string, category: string) => Promise<void>;
  onRemove: (domain: string) => Promise<void>;
  onToggleCategory: (category: string, enabled: boolean) => Promise<void>;
  onImport: () => Promise<void>;
  onFilterChange: (cat: string) => Promise<void>;
}

const CATEGORIES = ['all', 'ads', 'malware', 'tracking', 'social', 'custom'] as const;

const DnsPanel = ({
  dnsBlockList, dnsStats, dnsNeedsSetup,
  onSetup, onAdd, onRemove, onToggleCategory, onImport, onFilterChange,
}: Props) => {
  const [adding, setAdding] = useState(false);
  const [toggling, setToggling] = useState<string | null>(null);
  const [newDomain, setNewDomain] = useState('');
  const [newCategory, setNewCategory] = useState('custom');
  const [categoryFilter, setCategoryFilter] = useState('all');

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

  const handleFilterChange = async (cat: string) => {
    setCategoryFilter(cat);
    await onFilterChange(cat);
  };

  return (
    <section className="net-section">
      {dnsNeedsSetup && (
        <div className="net-dns-onboarding">
          <div className="net-dns-onboarding-icon">
            <ShieldAlert size={24} />
          </div>
          <div className="net-dns-onboarding-body">
            <h3 className="net-dns-onboarding-title">Set Up DNS Blocking</h3>
            <p className="net-dns-onboarding-text">
              DNS blocking needs permission to modify system DNS files.
              Click below to set this up once — after that, blocking works silently without any password prompts.
            </p>
          </div>
          <button className="net-btn-primary" onClick={onSetup} disabled={adding}>
            <ShieldCheck size={14} />
            {adding ? 'Setting up...' : 'Enable DNS Blocking'}
          </button>
        </div>
      )}

      <div className="net-section-header">
        <h2 className="net-section-title">DNS Block</h2>
        <div className="net-dns-meta">
          {dnsStats && (
            <span className={`net-dns-mode net-dns-mode--${dnsStats.mode}`}>
              {dnsStats.mode === 'dnsmasq'
                ? <><ShieldCheck size={14} /> dnsmasq</>
                : dnsStats.mode === 'hosts'
                  ? <><ShieldAlert size={14} /> /etc/hosts</>
                  : <><Ban size={14} /> not active</>}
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
                disabled={toggling === cat.id}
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
            disabled={adding}
            aria-label="Domain to block"
          />
          <select
            className="net-select"
            value={newCategory}
            onChange={(e) => setNewCategory(e.target.value)}
            disabled={adding}
            aria-label="Category"
          >
            <option value="custom">Custom</option>
            <option value="ads">Ads</option>
            <option value="malware">Malware</option>
            <option value="tracking">Tracking</option>
            <option value="social">Social</option>
          </select>
          <button
            className="net-btn-primary"
            onClick={handleAdd}
            disabled={adding || !newDomain.trim()}
          >
            <Plus size={14} />
            Add
          </button>
        </div>
        <div className="net-dns-import">
          <button
            className="net-btn-secondary"
            onClick={onImport}
            disabled={adding}
            title="Import built-in curated blocklists"
          >
            <Download size={14} />
            Import Blocklists
          </button>
        </div>
      </div>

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
              <th>Domain</th>
              <th>Category</th>
              <th>Source</th>
              <th>Added</th>
              <th style={{ width: 48 }}></th>
            </tr>
          </thead>
          <tbody>
            {dnsBlockList.length === 0 ? (
              <tr><td colSpan={5} className="net-empty">
                {dnsStats && dnsStats.totalBlocked === 0
                  ? 'No blocked domains. Import a blocklist to get started.'
                  : 'No domains in this category.'}
              </td></tr>
            ) : dnsBlockList.map((entry) => (
              <tr key={entry.domain} className={!entry.enabled ? 'net-row-disabled' : ''}>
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
                <td>
                  <button
                    className="net-icon-btn net-icon-btn--danger"
                    onClick={() => onRemove(entry.domain)}
                    title={`Remove ${entry.domain}`}
                    aria-label={`Remove ${entry.domain}`}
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
