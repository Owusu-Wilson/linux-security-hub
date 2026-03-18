import type { ReactNode } from 'react';
import { useNavigate } from 'react-router-dom';

interface ModuleCardProps {
  icon: ReactNode;
  name: string;
  status: string;
  path: string;
  statusOk?: boolean;
}

const ModuleCard = ({ icon, name, status, path, statusOk }: ModuleCardProps) => {
  const navigate = useNavigate();

  return (
    <button
      className="module-card"
      onClick={() => navigate(path)}
      aria-label={`Navigate to ${name}`}
    >
      <span className="module-card-icon">{icon}</span>
      <span className="module-card-name">{name}</span>
      <span
        className="module-card-status"
        style={{
          color: statusOk === undefined
            ? 'var(--text-secondary)'
            : statusOk
            ? 'var(--color-safe)'
            : 'var(--color-danger)',
        }}
      >
        {status}
      </span>
    </button>
  );
};

export default ModuleCard;
