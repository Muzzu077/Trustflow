import { useEffect, useRef, useState } from 'react';

/**
 * Custom editorial cursor. Small circle that:
 * - Grows when hovering interactive elements
 * - Shrinks on click
 * - Trails an optional monospace label (data-cursor-label attribute)
 *
 * Uses requestAnimationFrame for buttery movement and only mounts on
 * fine-pointer devices so mobile keeps its native touch behavior.
 */
export default function CustomCursor() {
  const dotRef = useRef(null);
  const labelRef = useRef(null);
  const [enabled, setEnabled] = useState(false);

  useEffect(() => {
    const mq = window.matchMedia('(pointer: fine)');
    setEnabled(mq.matches);
    const onChange = (e) => setEnabled(e.matches);
    mq.addEventListener?.('change', onChange);
    return () => mq.removeEventListener?.('change', onChange);
  }, []);

  useEffect(() => {
    if (!enabled) return;

    const dot = dotRef.current;
    const label = labelRef.current;
    if (!dot || !label) return;

    let x = window.innerWidth / 2;
    let y = window.innerHeight / 2;
    let tx = x, ty = y;
    let labelText = '';

    const onMove = (e) => {
      tx = e.clientX;
      ty = e.clientY;
    };

    const onDown = () => dot.classList.add('click');
    const onUp   = () => dot.classList.remove('click');

    const onOver = (e) => {
      const target = e.target.closest?.('[data-cursor]');
      if (target) {
        dot.classList.add('hover');
        const l = target.getAttribute('data-cursor-label');
        if (l && l !== labelText) {
          labelText = l;
          label.textContent = l;
        }
        if (l) label.classList.add('visible');
      } else {
        dot.classList.remove('hover');
        label.classList.remove('visible');
        labelText = '';
      }
    };

    let raf;
    const tick = () => {
      // Smooth follow with critically damped feel
      x += (tx - x) * 0.28;
      y += (ty - y) * 0.28;
      dot.style.transform = `translate(${x}px, ${y}px) translate(-50%, -50%)`;
      label.style.transform = `translate(${tx + 22}px, ${ty + 22}px)`;
      raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);

    window.addEventListener('mousemove', onMove);
    window.addEventListener('mousedown', onDown);
    window.addEventListener('mouseup', onUp);
    document.addEventListener('mouseover', onOver);

    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mousedown', onDown);
      window.removeEventListener('mouseup', onUp);
      document.removeEventListener('mouseover', onOver);
    };
  }, [enabled]);

  if (!enabled) return null;

  return (
    <>
      <div ref={dotRef} className="ed-cursor" aria-hidden="true" />
      <div ref={labelRef} className="ed-cursor-label" aria-hidden="true" />
    </>
  );
}
