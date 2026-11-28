/**
 * The single password-strength evaluator for the whole frontend:
 * zxcvbn (dictionary, l33t, date, sequence, spatial and repeat
 * matchers) instead of the old home-grown pool×length estimate,
 * which rated "correct horse battery staple" as 133-bit
 * "Excellent" and a generated 8-word passphrase as 264 bits.
 *
 * The zxcvbn packages (~1 MB with dictionaries) load lazily on
 * first use so the lock screen's first paint doesn't pay for
 * them; the result is cached for the session.
 */

export interface PasswordStrength {
  score: 0 | 1 | 2 | 3 | 4;
  label: string;
  /** log2 of zxcvbn's guess estimate, rounded. */
  entropyBits: number;
  isBreached: boolean;
  crackTimeLabel: string;
  feedback: string;
}

const LABELS = ['Very weak', 'Weak', 'Fair', 'Strong', 'Excellent'] as const;

type ZxcvbnFn = (
  password: string,
  userInputs?: string[]
) => {
  score: number;
  guesses: number;
  crackTimesDisplay: { offlineFastHashing1e10PerSecond: string };
  feedback: { warning: string; suggestions: string[] };
};

let loader: Promise<ZxcvbnFn> | null = null;

function loadZxcvbn(): Promise<ZxcvbnFn> {
  if (!loader) {
    loader = (async () => {
      const [core, common, en] = await Promise.all([
        import('@zxcvbn-ts/core'),
        import('@zxcvbn-ts/language-common'),
        import('@zxcvbn-ts/language-en'),
      ]);
      core.zxcvbnOptions.setOptions({
        translations: en.translations,
        graphs: common.adjacencyGraphs,
        dictionary: {
          ...common.dictionary,
          ...en.dictionary,
        },
      });
      return core.zxcvbn as unknown as ZxcvbnFn;
    })();
    // A failed chunk load must not poison the session: cache
    // only success, so the next call retries instead of
    // rethrowing the same rejection forever (which made
    // masterPasswordProblem throw and aborted the audit).
    loader.catch(() => {
      loader = null;
    });
  }
  return loader;
}

export const EMPTY_STRENGTH: PasswordStrength = {
  score: 0,
  label: 'Empty',
  entropyBits: 0,
  isBreached: false,
  crackTimeLabel: '—',
  feedback: 'Enter a password to check strength.',
};

/** Minimum zxcvbn score for a password that protects a whole
 * vault or backup (2 = "Fair", ~10^8 guesses before Argon2id
 * cost is even counted). */
export const MASTER_PASSWORD_MIN_SCORE = 2;

/**
 * THE master/backup password gate — the only strength judge
 * in the app. The meter the user watches and this check read
 * the same zxcvbn result, so they cannot disagree (the first
 * revamp build shipped a meter that said "Excellent" while a
 * separate backend estimator rejected the same password as
 * "too weak"). The backend keeps a floor only — 8 characters
 * and the common-password list — set so it can never overrule
 * a pass here. Returns a plain-words problem, or null when
 * the password may be used.
 */
export async function masterPasswordProblem(
  password: string,
  label = 'Master password'
): Promise<string | null> {
  if ([...password].length < 8) {
    return `${label} must be at least 8 characters long.`;
  }
  const strength = await evaluatePasswordStrength(password);
  if (strength.score >= MASTER_PASSWORD_MIN_SCORE) return null;
  return `That password is too weak. ${strength.feedback}`;
}

export async function evaluatePasswordStrength(
  password: string,
  userInputs: string[] = []
): Promise<PasswordStrength> {
  if (!password) return EMPTY_STRENGTH;
  const zxcvbn = await loadZxcvbn();
  const result = zxcvbn(password, userInputs.filter(Boolean));
  const score = Math.max(0, Math.min(4, result.score)) as PasswordStrength['score'];
  const feedbackParts = [
    result.feedback.warning,
    ...result.feedback.suggestions,
  ].filter(Boolean);
  return {
    score,
    label: LABELS[score],
    entropyBits: Math.max(0, Math.round(Math.log2(Math.max(1, result.guesses)))),
    isBreached: false,
    // zxcvbn's offline fast-hash scenario: 10^10 guesses/second.
    crackTimeLabel: result.crackTimesDisplay.offlineFastHashing1e10PerSecond,
    feedback:
      feedbackParts.join(' ') ||
      (score >= 3
        ? 'Solid protection against guessing attacks.'
        : 'Use a longer password or a generated passphrase.'),
  };
}
