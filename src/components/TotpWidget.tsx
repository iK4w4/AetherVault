import React, { useEffect, useState } from 'react';
import { Copy, Check, ShieldCheck } from 'lucide-react';
import {
  generateTotpCode,
  generateTotpCodeForEntry,
  getTotpCountdown,
  isValidTotpSecret,
  parseTotpInput,
} from '../utils/totp';

interface TotpWidgetProps {
  /** Raw stored field (editor drafts, unsaved entries). */
  secret?: string;
  /** Saved entry id: the backend reads the secret from its own
   * session cache, so it never enters the WebView. Takes
   * precedence over `secret` when both are given. */
  entryId?: string;
  onCopy: (code: string) => void;
  compact?: boolean;
}

export const TotpWidget: React.FC<TotpWidgetProps> = ({
  secret,
  entryId,
  onCopy,
  compact = false,
}) => {
  const entryMode = Boolean(entryId);
  const parsed = secret ? parseTotpInput(secret) : null;
  const [entryPeriod, setEntryPeriod] = useState(30);
  const [entryDigits, setEntryDigits] = useState(6);
  const [entrySteam, setEntrySteam] = useState(false);
  const [entryInvalid, setEntryInvalid] = useState(false);
  // Bumped to re-run the fetch effect: a manual retry, and the
  // automatic retries after a transient backend failure.
  const [retryNonce, setRetryNonce] = useState(0);
  const period = entryMode ? entryPeriod : parsed?.period || 30;
  const digits = entryMode ? entryDigits : parsed?.digits || 6;
  const placeholder = '-'.repeat(digits);
  // Refs mirror period/digits for the fetch effect: in entry
  // mode those values are LEARNED from the first fetch, and
  // keeping them as effect dependencies made the first fetch
  // re-trigger the whole effect (interval torn down, code
  // refetched, countdown re-anchored) for every non-default
  // entry. The effect reads the refs; state is render-only.
  // Synced in an effect, not during render: a discarded render
  // must not leave the refs pointing at uncommitted values.
  const periodRef = React.useRef(period);
  const digitsRef = React.useRef(digits);
  useEffect(() => {
    periodRef.current = period;
    digitsRef.current = digits;
  });

  // Consecutive entry-mode fetch failures, in a ref so the
  // count survives the fetch effect's re-runs (a retry re-runs
  // the effect; a per-effect counter would reset every time
  // and retry forever).
  const failuresRef = React.useRef(0);

  // A new entry (or a new secret in the editor) starts with a
  // clean slate: an invalid verdict earned by the PREVIOUS
  // entry's secret must not brand this one.
  useEffect(() => {
    failuresRef.current = 0;
    setEntryInvalid(false);
    setRetryNonce(0);
  }, [entryId, secret]);

  const [code, setCode] = useState<string>(placeholder);
  const [remaining, setRemaining] = useState<number>(period);
  const [copied, setCopied] = useState(false);
  const copiedTimerRef = React.useRef<number | null>(null);
  useEffect(() => {
    return () => {
      if (copiedTimerRef.current) window.clearTimeout(copiedTimerRef.current);
    };
  }, []);

  const valid = entryMode ? !entryInvalid : secret ? isValidTotpSecret(secret) : false;

  useEffect(() => {
    if (!valid) return;
    let active = true;
    // One transient backend error used to brand the secret
    // "invalid" permanently, with no way back short of
    // switching entries: now the fetch retries a few times
    // first, and the invalid state (if it is ever reached)
    // offers a manual retry.
    let retryTimer: number | null = null;

    // The Rust backend computes the code; the countdown is pure math,
    // so it runs locally. The backend is only re-asked when the TOTP
    // window rolls over (code changes) — not on every animation tick.
    let lastWindow = Math.floor(Date.now() / 1000 / periodRef.current);
    const fetchCode = async () => {
      try {
        if (entryMode) {
          const res = await generateTotpCodeForEntry(entryId!);
          if (active) {
            failuresRef.current = 0;
            setCode(res.code);
            setRemaining(res.remainingSecs);
            setEntryPeriod(res.step);
            setEntryDigits(res.code.length);
            setEntrySteam(res.steam);
            lastWindow = Math.floor(Date.now() / 1000 / res.step);
          }
          return;
        }
        const res = await generateTotpCode(
          secret!,
          periodRef.current,
          digitsRef.current,
          Date.now()
        );
        if (active) {
          setCode(res.code);
          // Anchor the countdown to the backend's own clock
          // sample — the code and the ring now agree.
          setRemaining(res.remainingSecs);
          lastWindow = Math.floor(Date.now() / 1000 / periodRef.current);
        }
      } catch {
        if (active) {
          if (entryMode) {
            failuresRef.current += 1;
            if (failuresRef.current <= 3) {
              retryTimer = window.setTimeout(() => {
                if (active) setRetryNonce((n) => n + 1);
              }, 1000);
            } else {
              setEntryInvalid(true);
            }
          } else {
            setCode('-'.repeat(digitsRef.current));
          }
        }
      }
    };

    void fetchCode();
    const interval = window.setInterval(() => {
      if (!active) return;
      const now = Date.now();
      const step = periodRef.current;
      setRemaining(getTotpCountdown(step, now).remaining);
      const curWindow = Math.floor(now / 1000 / step);
      if (curWindow !== lastWindow) {
        lastWindow = curWindow;
        void fetchCode();
      }
    }, 250);

    return () => {
      active = false;
      window.clearInterval(interval);
      if (retryTimer) window.clearTimeout(retryTimer);
    };
    // period/digits deliberately NOT dependencies (see the
    // refs above): in entry mode they are learned from the
    // fetch itself.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [secret, entryId, entryMode, valid, retryNonce]);

  if (!valid) {
    return (
      <div className="neu-inset-sm rounded-[14px] px-4 py-3 text-xs text-[var(--neu-danger)] flex items-center justify-between gap-3">
        <span>Invalid Base32 authenticator secret. Check the key in Edit mode.</span>
        {entryMode && (
          <button
            type="button"
            onClick={() => {
              failuresRef.current = 0;
              setEntryInvalid(false);
              setRetryNonce((n) => n + 1);
            }}
            className="neu-btn px-3 py-1.5 rounded-[10px] text-xs font-semibold text-[var(--neu-text)] whitespace-nowrap shrink-0"
          >
            Retry
          </button>
        )}
      </div>
    );
  }

  const splitAt = digits === 8 ? 4 : 3;
  // Steam codes are 5 letters/digits shown unspaced.
  const isSteam = entryMode ? entrySteam : Boolean(parsed?.steam);
  const formattedCode = isSteam
    ? code
    : `${code.slice(0, splitAt)} ${code.slice(splitAt)}`;
  const radius = compact ? 13 : 17;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference * (1 - remaining / period);
  const urgent = remaining <= Math.min(5, Math.ceil(period * 0.2));

  const handleCopy = () => {
    if (code === placeholder) return;
    onCopy(code);
    setCopied(true);
    if (copiedTimerRef.current) window.clearTimeout(copiedTimerRef.current);
    copiedTimerRef.current = window.setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div
      className={`neu-inset rounded-[16px] flex items-center justify-between gap-4 ${
        compact ? 'px-3.5 py-2.5' : 'px-4 py-3.5'
      }`}
    >
      <div className="flex items-center gap-3.5 min-w-0">
        <div className="relative flex items-center justify-center shrink-0" style={{ width: compact ? 34 : 42, height: compact ? 34 : 42 }}>
          <svg
            className="-rotate-90"
            width={compact ? 34 : 42}
            height={compact ? 34 : 42}
            viewBox={`0 0 ${compact ? 34 : 42} ${compact ? 34 : 42}`}
          >
            <circle
              cx={compact ? 17 : 21}
              cy={compact ? 17 : 21}
              r={radius}
              fill="none"
              stroke="var(--neu-divider)"
              strokeWidth="3"
            />
            <circle
              cx={compact ? 17 : 21}
              cy={compact ? 17 : 21}
              r={radius}
              fill="none"
              stroke={urgent ? 'var(--neu-danger)' : 'var(--neu-accent)'}
              strokeWidth="3"
              strokeLinecap="round"
              strokeDasharray={circumference}
              strokeDashoffset={strokeDashoffset}
              style={{ transition: 'stroke-dashoffset 0.35s linear, stroke 0.2s ease' }}
            />
          </svg>
          <span
            className="absolute font-mono text-[11px] font-semibold"
            style={{ color: urgent ? 'var(--neu-danger)' : 'var(--neu-text-muted)' }}
          >
            {remaining}
          </span>
        </div>

        <div className="min-w-0">
          {!compact && (
            <div className="flex items-center gap-1.5 text-xs text-[var(--neu-text-muted)] mb-0.5">
              <ShieldCheck className="w-3.5 h-3.5 text-[var(--neu-accent)]" />
              <span>One-Time Verification Code</span>
            </div>
          )}
          <div className="font-mono text-xl font-semibold tracking-wider text-[var(--neu-text)] select-all">
            {formattedCode}
          </div>
        </div>
      </div>

      <button
        type="button"
        onClick={handleCopy}
        aria-label="Copy 2FA verification code"
        className="neu-btn px-3.5 py-2 rounded-[14px] text-xs font-medium flex items-center gap-1.5 whitespace-nowrap shrink-0"
      >
        {copied ? (
          <>
            <Check className="w-3.5 h-3.5 text-[var(--neu-success)]" />
            <span className="text-[var(--neu-success)]">Copied</span>
          </>
        ) : (
          <>
            <Copy className="w-3.5 h-3.5 text-[var(--neu-text-muted)]" />
            <span>Copy</span>
          </>
        )}
      </button>
    </div>
  );
};
