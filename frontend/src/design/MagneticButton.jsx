import React, { useRef } from 'react';
import { motion, useMotionValue, useSpring } from 'framer-motion';

/**
 * A button that magnetically pulls toward the cursor when hovered.
 * Uses spring-damped motion values for a physical feel.
 *
 * Usage:
 *   <MagneticButton className="ed-btn ed-btn-primary" onClick={...}>
 *     Start Deploying →
 *   </MagneticButton>
 */
export default function MagneticButton({
  children,
  className = '',
  as = 'button',
  strength = 0.35,
  ...rest
}) {
  const ref = useRef(null);

  const x = useMotionValue(0);
  const y = useMotionValue(0);
  const sx = useSpring(x, { stiffness: 180, damping: 15, mass: 0.6 });
  const sy = useSpring(y, { stiffness: 180, damping: 15, mass: 0.6 });

  const onMove = (e) => {
    const el = ref.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const cx = rect.left + rect.width / 2;
    const cy = rect.top + rect.height / 2;
    x.set((e.clientX - cx) * strength);
    y.set((e.clientY - cy) * strength);
  };

  const onLeave = () => {
    x.set(0);
    y.set(0);
  };

  const Motion = as === 'a' ? motion.a : motion.button;

  return (
    <Motion
      ref={ref}
      className={className}
      style={{ x: sx, y: sy }}
      onMouseMove={onMove}
      onMouseLeave={onLeave}
      data-cursor="hover"
      {...rest}
    >
      {children}
    </Motion>
  );
}
