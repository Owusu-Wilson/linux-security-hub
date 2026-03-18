import type { ShieldState } from '../types';

interface ShieldIndicatorProps {
  score: number;
}

function getShieldState(score: number): ShieldState {
  if (score >= 80) return 'green';
  if (score >= 50) return 'orange';
  return 'red';
}

const STATE_COLORS: Record<ShieldState, string> = {
  green: 'var(--color-safe)',
  orange: 'var(--color-warning)',
  red: 'var(--color-danger)',
};

const ShieldIndicator = ({ score }: ShieldIndicatorProps) => {
  const state = getShieldState(score);
  const fill = STATE_COLORS[state];

  return (
    <svg
      width="120"
      height="140"
      viewBox="0 0 120 140"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-label={`Security shield: ${state}`}
      role="img"
    >
      {/* Shield drop shadow / glow */}
      <defs>
        <filter id="shield-glow" x="-20%" y="-20%" width="140%" height="140%">
          <feDropShadow dx="0" dy="0" stdDeviation="6" floodColor={fill} floodOpacity="0.5" />
        </filter>
      </defs>

      {/* Shield body */}
      <path
        d="M60 4 L108 24 L108 68 C108 98 84 122 60 132 C36 122 12 98 12 68 L12 24 Z"
        fill={fill}
        filter="url(#shield-glow)"
        opacity="0.9"
      />

      {/* Shield inner highlight */}
      <path
        d="M60 16 L98 32 L98 68 C98 92 78 112 60 120 C42 112 22 92 22 68 L22 32 Z"
        fill={fill}
        opacity="0.3"
      />

      {/* Checkmark */}
      <path
        d="M40 70 L54 84 L82 56"
        stroke="white"
        strokeWidth="6"
        strokeLinecap="round"
        strokeLinejoin="round"
        fill="none"
      />
    </svg>
  );
};

export { getShieldState };
export default ShieldIndicator;
