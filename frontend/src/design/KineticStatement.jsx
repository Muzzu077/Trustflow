import React from 'react';
import { motion } from 'framer-motion';

/**
 * Kinetic statement — a single-viewport moment where a serif sentence
 * assembles word-by-word when the section scrolls into view.
 *
 * NOTE: previous version used a 220vh sticky container driven by scroll
 * progress. That created a "dead black scroll" corridor before and after
 * the reveal. This version uses `whileInView` + staggered delays so the
 * animation runs on a fixed 2-second timeline the instant the section
 * enters — the surrounding scroll is normal, and only one screen of
 * black is ever visible.
 */
const EASE = [0.22, 1, 0.36, 1];

export default function KineticStatement({
  eyebrow = 'A NOTE FROM THE EDITORS',
  words = ["We don't", 'blink.', 'We', 'block.'],
  footnote = 'The average SOC analyst sees an alert 4 seconds after a compromise begins. TrustFlow acts in 68 milliseconds — measured, not marketed.',
}) {
  const viewportOnce = { once: true, margin: '-15% 0px -15% 0px' };
  const perWord = 0.28;
  const startDelay = 0.15;

  return (
    <section className="ed-kinetic">
      <div className="ed-kinetic-inner">
        <motion.div
          className="ed-kinetic-eyebrow ed-mono"
          initial={{ opacity: 0, y: 20 }}
          whileInView={{ opacity: 1, y: 0 }}
          viewport={viewportOnce}
          transition={{ duration: 0.7, ease: EASE }}
        >
          {eyebrow}
        </motion.div>

        <h2 className="ed-kinetic-head ed-display">
          {words.map((w, i) => (
            <motion.span
              key={`${w}-${i}`}
              className="ed-kinetic-word"
              initial={{ opacity: 0, y: 44, filter: 'blur(18px)' }}
              whileInView={{ opacity: 1, y: 0, filter: 'blur(0px)' }}
              viewport={viewportOnce}
              transition={{
                duration: 1.05,
                delay: startDelay + i * perWord,
                ease: EASE,
              }}
              style={{ display: 'inline-block', marginRight: '0.32em' }}
            >
              {w}
            </motion.span>
          ))}
        </h2>

        <motion.p
          className="ed-kinetic-footnote"
          initial={{ opacity: 0, y: 16 }}
          whileInView={{ opacity: 1, y: 0 }}
          viewport={viewportOnce}
          transition={{
            duration: 0.9,
            delay: startDelay + words.length * perWord + 0.15,
            ease: EASE,
          }}
        >
          <span className="ed-mono" style={{ marginRight: '0.75rem' }}>—</span>
          {footnote}
        </motion.p>
      </div>
    </section>
  );
}
