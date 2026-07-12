import { useEffect, useRef, useState } from 'react';

/**
 * Right-edge scroll progress rail + a small monospace percentage in the
 * bottom-right corner. Purely visual; passive listeners.
 */
export default function ScrollProgress() {
  const fillRef = useRef(null);
  const [pct, setPct] = useState(0);

  useEffect(() => {
    const onScroll = () => {
      const doc = document.documentElement;
      const scrolled = doc.scrollTop || document.body.scrollTop;
      const height = (doc.scrollHeight - doc.clientHeight) || 1;
      const p = Math.max(0, Math.min(1, scrolled / height));
      if (fillRef.current) fillRef.current.style.height = `${p * 100}%`;
      setPct(Math.round(p * 100));
    };
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', onScroll, { passive: true });
    return () => {
      window.removeEventListener('scroll', onScroll);
      window.removeEventListener('resize', onScroll);
    };
  }, []);

  return (
    <>
      <div className="ed-scroll-progress" aria-hidden="true">
        <div ref={fillRef} className="ed-scroll-progress-fill" />
      </div>
      <div className="ed-scroll-progress-percent" aria-hidden="true">
        {String(pct).padStart(3, '0')} / 100
      </div>
    </>
  );
}
