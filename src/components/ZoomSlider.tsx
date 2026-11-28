import React, { useEffect, useRef, useState } from 'react';
import { Minus, Monitor, Plus } from 'lucide-react';
import { ZOOM_MAX, ZOOM_MIN, clampZoom } from '../utils/zoom';

/**
 * Interface-zoom slider, fourth design — built the way
 * design systems say a slider over an expensive, global
 * effect must be built (deferred feedback):
 *
 * The slider OWNS the drag. While it moves, only the knob,
 * the fill, the readout and the drag bubble update — all
 * local state, all instant. The app does NOT rescale during
 * the drag. That is the whole fix for the lag: this control
 * lives inside the page zoom it sets, so every live apply
 * rescaled the slider itself mid-drag, moved the track
 * under the pointer, and made the browser recompute the
 * drag against a new geometry — worst exactly on small,
 * careful moves. (A documented disease: sliders under a
 * scale transform drag badly.) One apply, at release, has
 * no loop to fight.
 *
 * Fine adjustment gets steppers: − / + move 5% and apply
 * immediately (a click is a single rescale, no loop), the
 * arrow keys move 1% (Page Up/Down 10%), and clicking a
 * tick label jumps straight to it. The value commits —
 * and the vault saves — exactly once per gesture.
 */

const MIN_PCT = Math.round(ZOOM_MIN * 100); // 80
const MAX_PCT = Math.round(ZOOM_MAX * 100); // 150
const TICKS = [80, 100, 125, 150];
const STEP_PCT = 5;

interface ZoomSliderProps {
  zoom: number;
  onCommit: (z: number) => void;
}

export const ZoomSlider: React.FC<ZoomSliderProps> = ({ zoom, onCommit }) => {
  const committedPct = Math.round(zoom * 100);
  const [draft, setDraft] = useState(committedPct);
  const [engaged, setEngaged] = useState(false); // dragging or keyboard-focused
  const draftRef = useRef(draft);
  draftRef.current = draft;
  // The last value THIS component committed. commitDraft
  // guards against the stale `committedPct` prop — but the
  // prop round-trips through an async vault save, so a
  // pointer-up commit followed by a blur (or key-up then
  // blur) before the new prop lands committed the same value
  // twice: two vault saves, two backup rotations, one
  // gesture. This ref closes that window.
  const lastCommittedRef = useRef(committedPct);

  // External change (e.g. a settings load) re-syncs the knob.
  useEffect(() => {
    setDraft(Math.round(zoom * 100));
    lastCommittedRef.current = Math.round(zoom * 100);
  }, [zoom]);

  const applyNow = (pct: number) => {
    const clamped = Math.round(clampZoom(pct / 100) * 100);
    setDraft(clamped);
    if (clamped !== committedPct && clamped !== lastCommittedRef.current) {
      lastCommittedRef.current = clamped;
      onCommit(clamped / 100);
    }
  };

  const commitDraft = () => {
    if (
      draftRef.current !== committedPct &&
      draftRef.current !== lastCommittedRef.current
    ) {
      lastCommittedRef.current = draftRef.current;
      onCommit(draftRef.current / 100);
    }
  };

  const dirty = draft !== committedPct;
  const fillPct = ((draft - MIN_PCT) / (MAX_PCT - MIN_PCT)) * 100;
  // Knob center, as a CSS expression over the input's own box:
  // half the knob at 0%, the rest of the travel after that.
  const knobCenter = `calc(0.6875rem + (100% - 1.375rem) * ${fillPct / 100})`;

  const stepperBtn =
    'neu-raised-xs w-8 h-8 rounded-full flex items-center justify-center shrink-0 text-[var(--neu-text-muted)] hover:text-[var(--neu-accent)] active:scale-95 transition-all disabled:opacity-40 disabled:pointer-events-none';

  return (
    <div className="space-y-2">
      <span className="text-xs font-semibold text-[var(--neu-text)] flex items-center justify-between gap-1.5">
        <span className="flex items-center gap-1.5">
          <Monitor className="w-3.5 h-3.5 text-[var(--neu-text-muted)]" />
          <span>Interface Zoom</span>
        </span>
        <span className="flex items-center gap-2">
          <span className="neu-raised-xs rounded-full px-2.5 py-0.5 font-mono text-[11px] font-semibold text-[var(--neu-accent)]">
            {draft}%
          </span>
          {draft !== 100 && (
            <button
              type="button"
              onClick={() => applyNow(100)}
              className="text-[11px] font-semibold text-[var(--neu-text-muted)] hover:text-[var(--neu-accent)]"
            >
              Reset
            </button>
          )}
        </span>
      </span>

      <div className="flex items-center gap-2.5">
        <button
          type="button"
          aria-label="Zoom out 5 percent"
          disabled={draft <= MIN_PCT}
          onClick={() => applyNow(draft - STEP_PCT)}
          className={stepperBtn}
        >
          <Minus className="w-4 h-4" />
        </button>

        <div className="neu-inset-sm rounded-[14px] px-4 pt-2.5 pb-2.5 flex-1 min-w-0">
          <div className="relative">
            {engaged && (
              <span
                aria-hidden="true"
                className="neu-raised-xs absolute -top-8 z-10 -translate-x-1/2 rounded-full px-2 py-0.5 font-mono text-[11px] font-semibold text-[var(--neu-accent)] pointer-events-none whitespace-nowrap"
                style={{ left: knobCenter }}
              >
                {draft}%
              </span>
            )}
            <input
              type="range"
              min={MIN_PCT}
              max={MAX_PCT}
              step={1}
              value={draft}
              aria-label="Interface zoom"
              onChange={(e) => setDraft(Number(e.target.value))}
              onPointerDown={() => setEngaged(true)}
              onPointerUp={() => {
                setEngaged(false);
                commitDraft();
              }}
              onPointerCancel={() => {
                setEngaged(false);
                setDraft(committedPct);
              }}
              onFocus={() => setEngaged(true)}
              onBlur={() => {
                setEngaged(false);
                commitDraft();
              }}
              onKeyUp={commitDraft}
              className="neu-range w-full"
              style={{ '--fill': `${fillPct}%` } as React.CSSProperties}
            />
          </div>
          {/* Tick strip inset by half the knob width on both
              sides, so each label sits exactly under the knob's
              center at that value. Labels are buttons: a click
              jumps there and applies at once. */}
          <div className="relative h-5 mx-[0.6875rem]">
            {TICKS.map((t) => {
              const left = ((t - MIN_PCT) / (MAX_PCT - MIN_PCT)) * 100;
              return (
                <button
                  key={t}
                  type="button"
                  onClick={() => applyNow(t)}
                  aria-label={`Zoom to ${t} percent`}
                  className="absolute top-0 flex flex-col items-center gap-1 -translate-x-1/2 group"
                  style={{ left: `${left}%` }}
                >
                  <span
                    className={`block w-[3px] h-[3px] rounded-full ${
                      draft === t
                        ? 'bg-[var(--neu-accent)]'
                        : 'bg-[var(--neu-text-subtle)] group-hover:bg-[var(--neu-accent)]'
                    }`}
                  />
                  <span
                    className={`text-[10px] font-mono leading-none ${
                      draft === t
                        ? 'text-[var(--neu-accent)] font-semibold'
                        : 'text-[var(--neu-text-muted)] group-hover:text-[var(--neu-accent)]'
                    }`}
                  >
                    {t}%
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        <button
          type="button"
          aria-label="Zoom in 5 percent"
          disabled={draft >= MAX_PCT}
          onClick={() => applyNow(draft + STEP_PCT)}
          className={stepperBtn}
        >
          <Plus className="w-4 h-4" />
        </button>
      </div>

      {/* Reserved line: keeps the layout still while the
          hint comes and goes. */}
      <p className="h-4 text-right text-[11px] text-[var(--neu-text-muted)]">
        {dirty && engaged ? 'Release to apply the new size.' : ''}
      </p>
    </div>
  );
};
