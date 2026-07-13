import { useEffect, useState } from 'react';
import { motion } from 'framer-motion';

export default function TrustScoreRing({ score = 100, trend = "+2", size = 150 }) {
  const [currentScore, setCurrentScore] = useState(0);

  // Animate score digit on load
  useEffect(() => {
    let start = 0;
    const duration = 1000;
    const end = Math.min(100, Math.max(0, score));
    if (end === 0) return;
    const timer = setInterval(() => {
      start += 2;
      if (start >= end) {
        setCurrentScore(end);
        clearInterval(timer);
      } else {
        setCurrentScore(start);
      }
    }, 16);
    return () => clearInterval(timer);
  }, [score]);

  // Determine Grade
  const getGrade = (s) => {
    if (s >= 97) return 'A+';
    if (s >= 93) return 'A';
    if (s >= 85) return 'B';
    if (s >= 75) return 'C';
    if (s >= 60) return 'D';
    return 'F';
  };

  // Determine Grade Colors
  const getGradeColor = (s) => {
    if (s >= 85) return 'var(--accent-green, #059669)';
    if (s >= 70) return 'var(--accent-amber, #D97706)';
    return 'var(--accent-red, #B91C1C)';
  };

  const grade = getGrade(score);
  const color = getGradeColor(score);

  // SVG parameters
  const strokeWidth = size * 0.08;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (currentScore / 100) * circumference;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', gap: 12 }}>
      <div style={{ position: 'relative', width: size, height: size }}>
        {/* SVG Circle Gauge */}
        <svg width={size} height={size} style={{ transform: 'rotate(-90deg)' }}>
          {/* Background Ring */}
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="transparent"
            stroke="var(--border-mid, rgba(161, 161, 170, 0.2))"
            strokeWidth={strokeWidth}
          />
          {/* Active Colored Gauge */}
          <motion.circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="transparent"
            stroke={color}
            strokeWidth={strokeWidth}
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            strokeLinecap="round"
            transition={{ duration: 1, ease: 'easeOut' }}
          />
        </svg>

        {/* Core Inside Ring */}
        <div style={{
          position: 'absolute',
          top: strokeWidth,
          left: strokeWidth,
          right: strokeWidth,
          bottom: strokeWidth,
          borderRadius: '50%',
          background: 'var(--bg-glass-heavy, rgba(255, 255, 255, 0.4))',
          backdropFilter: 'blur(10px)',
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          justifyContent: 'center',
          border: '1px solid var(--border-light, rgba(255, 255, 255, 0.4))',
          boxShadow: 'var(--shadow-md)'
        }}>
          <span style={{
            fontFamily: 'var(--ed-mono, var(--font-mono), monospace)',
            fontSize: size * 0.1,
            color: 'var(--text-secondary)',
            fontWeight: 500
          }}>
            {currentScore}/100
          </span>
          <span style={{
            fontFamily: 'var(--ed-serif, var(--font-display), serif)',
            fontSize: size * 0.28,
            color: 'var(--text-primary)',
            fontWeight: 700,
            lineHeight: 1.1,
            marginTop: -2
          }}>
            {grade}
          </span>
        </div>
      </div>

      {/* Trend delta label */}
      {trend && (
        <div style={{
          display: 'inline-flex',
          alignItems: 'center',
          gap: 6,
          padding: '4px 10px',
          background: 'rgba(255,255,255,0.45)',
          border: '1px solid var(--border-mid)',
          borderRadius: 100,
          fontSize: '0.7rem',
          fontFamily: 'var(--font-mono)',
          color: 'var(--text-secondary)',
          boxShadow: 'var(--shadow-sm)'
        }}>
          <span style={{ color: trend.startsWith('+') ? 'var(--accent-green)' : 'var(--accent-red)', fontWeight: 600 }}>
            {trend.startsWith('+') ? '↑' : '↓'} {trend}
          </span>
          <span style={{ color: 'var(--text-muted)' }}>this week</span>
        </div>
      )}
    </div>
  );
}
