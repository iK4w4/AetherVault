import { useEffect, useRef } from 'react';

/**
 * Top-fade mask only once the container is actually scrolled.
 * The .neu-scroll-fade mask used to fade the top 26px at all
 * times, so the first row of every list sat washed out at
 * rest. This hook toggles `is-scrolled` on the element; the
 * CSS applies the mask only under that class.
 */
export function useScrollFade<T extends HTMLElement>() {
  const ref = useRef<T | null>(null);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const update = () => {
      el.classList.toggle('is-scrolled', el.scrollTop > 4);
    };
    update();
    el.addEventListener('scroll', update, { passive: true });
    return () => el.removeEventListener('scroll', update);
  }, []);

  return ref;
}
