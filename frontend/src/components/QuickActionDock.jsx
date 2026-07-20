import React from 'react';
import { Play, Upload, FileText, Search, Bot } from 'lucide-react';

export default function QuickActionDock({ onUploadClick, onSearchClick, navigate }) {
  const actions = [
    {
      label: 'START SCAN',
      icon: Play,
      onClick: () => navigate ? navigate('/attack-surface') : (window.location.href = '/attack-surface'),
      primary: true
    },
    {
      label: 'UPLOAD LOGS',
      icon: Upload,
      onClick: onUploadClick || (() => {})
    },
    {
      label: 'GENERATE REPORT',
      icon: FileText,
      onClick: () => navigate ? navigate('/attack-surface') : (window.location.href = '/attack-surface')
    },
    {
      label: 'SEARCH THREATS',
      icon: Search,
      onClick: () => {
        if (onSearchClick) onSearchClick();
        else window.dispatchEvent(new CustomEvent('tf:open-search'));
      }
    },
    {
      label: 'AI COPILOT',
      icon: Bot,
      onClick: () => navigate ? navigate('/copilot') : (window.location.href = '/copilot')
    }
  ];

  return (
    <div style={{
      display: 'inline-flex',
      alignItems: 'center',
      gap: 8,
      padding: '4px',
      background: 'rgba(228, 228, 230, 0.4)',
      border: '1px solid var(--border-mid)',
      borderRadius: '100px',
      backdropFilter: 'blur(12px)',
      boxShadow: 'var(--shadow-sm)'
    }}>
      {actions.map((act, idx) => {
        const Icon = act.icon;
        return (
          <button
            key={idx}
            onClick={act.onClick}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: 6,
              padding: '6px 14px',
              borderRadius: '100px',
              fontFamily: 'var(--font-mono, monospace)',
              fontSize: '0.68rem',
              fontWeight: 600,
              letterSpacing: '0.06em',
              cursor: 'pointer',
              border: act.primary ? 'none' : '1px solid var(--border-light)',
              background: act.primary ? 'var(--accent)' : 'var(--bg-elevated)',
              color: act.primary ? 'white' : 'var(--text-secondary)',
              transition: 'all 0.18s cubic-bezier(0.22, 1, 0.36, 1)'
            }}
            onMouseEnter={e => {
              e.currentTarget.style.transform = 'scale(1.02)';
              if (!act.primary) {
                e.currentTarget.style.background = 'var(--bg-hover)';
                e.currentTarget.style.borderColor = 'var(--accent)';
              } else {
                e.currentTarget.style.background = 'var(--accent-hot, #EA580C)';
              }
            }}
            onMouseLeave={e => {
              e.currentTarget.style.transform = 'scale(1)';
              if (!act.primary) {
                e.currentTarget.style.background = 'var(--bg-elevated)';
                e.currentTarget.style.borderColor = 'var(--border-light)';
              } else {
                e.currentTarget.style.background = 'var(--accent)';
              }
            }}
          >
            <Icon size={12} />
            <span>{act.label}</span>
          </button>
        );
      })}
    </div>
  );
}
