import React, { useEffect, useState } from 'react';
import {
  EMPTY_STRENGTH,
  evaluatePasswordStrength,
  PasswordStrength,
} from '../utils/strength';

interface StrengthMeterProps {
  password: string;
  compact?: boolean;
  showCrackTime?: boolean;
  /** Extra zxcvbn user inputs (entry title, username) so a
   * password containing them scores honestly. */
  userInputs?: string[];
}

export const StrengthMeter: React.FC<StrengthMeterProps> = ({
  password,
  compact = false,
  showCrackTime = false,
  userInputs = [],
}) => {
  const [strength, setStrength] = useState<PasswordStrength>(EMPTY_STRENGTH);

  useEffect(() => {
    let active = true;
    if (!password) {
      setStrength(EMPTY_STRENGTH);
      return;
    }
    // zxcvbn loads lazily (~1 MB of dictionaries); until the
    // first result lands the meter keeps its previous reading.
    void evaluatePasswordStrength(password, userInputs).then((s) => {
      if (active) setStrength(s);
    });
    return () => {
      active = false;
    };
    // userInputs is a fresh array per render in some callers;
    // the password is the meaningful trigger.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [password]);

  const barColor =
    strength.score <= 1
      ? 'var(--neu-danger)'
      : strength.score === 2
      ? 'var(--neu-warning)'
      : strength.score === 3
      ? 'var(--neu-accent)'
      : 'var(--neu-success)';

  const filledCount = !password
    ? 0
    : strength.score === 0
    ? 1
    : strength.score === 1
    ? 1
    : strength.score === 2
    ? 2
    : strength.score === 3
    ? 3
    : 4;

  return (
    <div
      className="space-y-1.5"
      // The bars are decorative; in compact mode there is no
      // text at all, so without this the meter exposes
      // nothing to assistive tech.
      role="img"
      aria-label={password ? `Password strength: ${strength.label}` : 'Password strength: not entered'}
    >
      <div className="grid grid-cols-4 gap-2" aria-hidden="true">
        {[0, 1, 2, 3].map((idx) => (
          <div
            key={idx}
            className="neu-inset-sm h-2 rounded-full overflow-hidden p-[1px]"
          >
            <div
              className="h-full rounded-full transition-all duration-200"
              style={{
                width: idx < filledCount ? '100%' : '0%',
                backgroundColor: barColor,
              }}
            />
          </div>
        ))}
      </div>
      {!compact && (
        <div className="flex items-center justify-between gap-3 text-xs">
          <span
            className="font-semibold whitespace-nowrap shrink-0"
            style={{ color: password ? barColor : 'var(--neu-text-muted)' }}
          >
            {strength.label}
            {password ? ` · ${strength.entropyBits} bits` : ''}
            {password && showCrackTime ? ` · Est. crack: ${strength.crackTimeLabel}` : ''}
          </span>
          <span className="text-[var(--neu-text-muted)] truncate">
            {strength.feedback}
          </span>
        </div>
      )}
    </div>
  );
};
