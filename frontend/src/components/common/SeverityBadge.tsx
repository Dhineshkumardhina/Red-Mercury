import React from 'react';

export type SeverityLevel = 'CRITICAL' | 'critical' | 'HIGH' | 'high' | 'MEDIUM' | 'medium' | 'LOW' | 'low';

interface SeverityBadgeProps {
  severity: SeverityLevel;
  className?: string;
  size?: 'sm' | 'md';
}

export const SeverityBadge: React.FC<SeverityBadgeProps> = ({ severity, className = '', size = 'md' }) => {
  const norm = severity.toUpperCase();

  const configs: Record<string, { bg: string; text: string; border: string; label: string }> = {
    CRITICAL: {
      bg: 'bg-slate-900',
      text: 'text-white',
      border: 'border-slate-900',
      label: 'Critical',
    },
    HIGH: {
      bg: 'bg-slate-200',
      text: 'text-slate-900',
      border: 'border-slate-300',
      label: 'High',
    },
    MEDIUM: {
      bg: 'bg-slate-100',
      text: 'text-slate-700',
      border: 'border-slate-200',
      label: 'Medium',
    },
    LOW: {
      bg: 'bg-white',
      text: 'text-slate-600',
      border: 'border-slate-200',
      label: 'Low',
    },
  };

  const current = configs[norm] || configs.LOW;
  const sizeClasses = size === 'sm' ? 'px-2 py-0.5 text-[10px]' : 'px-2.5 py-0.5 text-xs';

  return (
    <span
      className={`inline-flex items-center rounded-md font-sans font-semibold border ${current.bg} ${current.text} ${current.border} ${sizeClasses} ${className}`}
    >
      {current.label}
    </span>
  );
};
