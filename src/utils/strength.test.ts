import { describe, expect, it } from 'vitest';
import {
  evaluatePasswordStrength,
  masterPasswordProblem,
} from './strength';

describe('masterPasswordProblem (the single strength gate)', () => {
  it('rejects under 8 characters with the length message', async () => {
    const problem = await masterPasswordProblem('Ab1!xyz');
    expect(problem).toContain('at least 8 characters');
  });

  it('rejects a common password the meter rates at the bottom', async () => {
    const strength = await evaluatePasswordStrength('password');
    expect(strength.score).toBe(0);
    const problem = await masterPasswordProblem('password');
    expect(problem).toContain('too weak');
  });

  it('rejects a repeated-character password', async () => {
    const problem = await masterPasswordProblem('aaaaaaaa');
    expect(problem).toContain('too weak');
  });

  it('accepts what the meter calls Excellent — gate and meter agree', async () => {
    // A patterned-but-unpredictable password of the kind the
    // old backend Shannon gate rejected while zxcvbn rated it
    // Excellent: the two judges must never split again.
    const candidate = 'Tr7!mango#Quiz9';
    const strength = await evaluatePasswordStrength(candidate);
    expect(strength.score).toBeGreaterThanOrEqual(2);
    await expect(masterPasswordProblem(candidate)).resolves.toBeNull();
  });

  it('accepts a generated-style passphrase', async () => {
    await expect(
      masterPasswordProblem('dragon-shadow-monkey-ninja-castle-river-7')
    ).resolves.toBeNull();
  });
});
