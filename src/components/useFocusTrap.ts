import { useEffect } from 'react';

/**
 * Focus trap + restore for modal dialogs. While `active`, Tab
 * and Shift+Tab cycle inside the container referenced by
 * `containerRef`; when the dialog closes, focus returns to
 * whatever had it before the dialog opened. Without this,
 * keyboard focus escapes behind the modal (and screen readers
 * wander the obscured page), and closing a dialog dumps focus
 * on <body>.
 */
export function useFocusTrap(
  containerRef: React.RefObject<HTMLElement | null>,
  active: boolean
) {
  useEffect(() => {
    if (!active) return;
    const container = containerRef.current;
    if (!container) return;
    const previouslyFocused = document.activeElement as HTMLElement | null;

    const focusables = () =>
      Array.from(
        container.querySelectorAll<HTMLElement>(
          'button:not([disabled]), input:not([disabled]), textarea:not([disabled]), select:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])'
        )
      ).filter((el) => el.offsetParent !== null || el === document.activeElement);

    const handleKey = (e: KeyboardEvent) => {
      if (e.key !== 'Tab') return;
      const items = focusables();
      if (items.length === 0) return;
      const first = items[0];
      const last = items[items.length - 1];
      // Focus OUTSIDE the container (it happens when a nested
      // prompt opens and closes over this dialog: the inner
      // trap's cleanup restores focus to a background element,
      // and this trap then re-activates with focus nowhere
      // near it): pull focus back inside instead of letting
      // Tab walk the obscured page.
      if (!container.contains(document.activeElement)) {
        e.preventDefault();
        (e.shiftKey ? last : first).focus();
        return;
      }
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    };
    document.addEventListener('keydown', handleKey, true);
    return () => {
      document.removeEventListener('keydown', handleKey, true);
      previouslyFocused?.focus?.();
    };
  }, [containerRef, active]);
}
