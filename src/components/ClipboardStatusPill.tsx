import React, { useEffect, useState } from 'react';
import { ClipboardCheck } from 'lucide-react';

interface ClipboardStatusPillProps {
  label: string;
  totalSeconds: number;
  /** Bumped per copy so a fresh copy restarts the countdown. */
  copyNonce: number;
  onClearNow: () => void;
  onExpire: () => void;
}

/**
 * The "copied — clearing in Ns" pill. The countdown lives in
 * this leaf component on purpose: it used to be App-level
 * state ticking every second, which re-rendered the ENTIRE
 * app (entry list, detail pane, everything) once per second
 * for the whole TTL after every copy.
 */
export const ClipboardStatusPill: React.FC<ClipboardStatusPillProps> = ({
  label,
  totalSeconds,
  copyNonce,
  onClearNow,
  onExpire,
}) => {
  const [secondsLeft, setSecondsLeft] = useState(totalSeconds);

  useEffect(() => {
    setSecondsLeft(totalSeconds);
    if (totalSeconds <= 0) return;
    // Deadline-based, not decrement-based: WebView2 throttles
    // timers in a hidden (tray) window, so a per-tick
    // decrement drifts — the pill would claim "Clearing in
    // 12s" long after the backend reaper already wiped the
    // clipboard. Compute the remainder from the wall clock on
    // every tick, like the LockScreen countdown does.
    const deadline = Date.now() + totalSeconds * 1000;
    const id = window.setInterval(() => {
      setSecondsLeft(Math.max(0, Math.ceil((deadline - Date.now()) / 1000)));
    }, 250);
    const expireId = window.setTimeout(() => {
      // The backend reaper owns the actual clear: it only
      // wipes the clipboard if it still holds this secret.
      onExpire();
    }, totalSeconds * 1000);
    return () => {
      window.clearInterval(id);
      window.clearTimeout(expireId);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [copyNonce, totalSeconds]);

  if (secondsLeft <= 0) return null;

  return (
    <div
      className="pointer-events-auto neu-raised rounded-[16px] px-4 py-3 flex items-center gap-3"
      role="status"
      aria-live="polite"
    >
      <ClipboardCheck className="w-4 h-4 text-[var(--neu-accent)] shrink-0" />
      <div className="text-xs">
        <span className="font-semibold text-[var(--neu-text)]">{label} copied</span>
        {/* The countdown is aria-hidden: inside an aria-live
            region it would re-announce "Clearing in 19s… 18s…
            17s…" every second for the whole TTL. */}
        <span className="text-[var(--neu-text-muted)]" aria-hidden="true">
          {' '}· Clearing in{' '}
          <span className="font-mono font-semibold text-[var(--neu-text)]">
            {secondsLeft}s
          </span>
        </span>
      </div>
      <button
        type="button"
        onClick={onClearNow}
        className="neu-btn px-2.5 py-1 rounded-[10px] text-[11px] font-semibold"
      >
        Clear
      </button>
    </div>
  );
};
