import { describe, expect, it } from 'vitest';
import {
  CLASSIC_ID,
  MANAGED_VARS,
  PALETTES,
  applyPalette,
  derivePaletteVars,
  isPaletteId,
} from './palettes';

describe('color palettes', () => {
  it('ships the sixteen stacks with unique ids', () => {
    expect(PALETTES).toHaveLength(16);
    expect(new Set(PALETTES.map((p) => p.id)).size).toBe(16);
    for (const p of PALETTES) {
      expect(p.slots).toHaveLength(6);
      for (const slot of p.slots) expect(slot).toMatch(/^#[0-9a-fA-F]{6}$/);
    }
  });

  it('derivePaletteVars returns no vars for classic or unknown ids', () => {
    // 'classic' is not derived — the stylesheet's own values
    // rule. The paletteById Forest fallback used to make this
    // return Forest's tokens to any direct caller.
    expect(derivePaletteVars(CLASSIC_ID, 'dark')).toEqual({});
    expect(derivePaletteVars(CLASSIC_ID, 'light')).toEqual({});
    expect(derivePaletteVars('nope', 'dark')).toEqual({});
  });

  it('recognizes classic and palette ids, rejects strangers', () => {
    expect(isPaletteId(CLASSIC_ID)).toBe(true);
    expect(isPaletteId('forest')).toBe(true);
    expect(isPaletteId('nope')).toBe(false);
    expect(isPaletteId(undefined)).toBe(false);
  });

  it('derives every managed token in both modes', () => {
    for (const p of PALETTES) {
      for (const mode of ['light', 'dark'] as const) {
        const vars = derivePaletteVars(p.id, mode);
        for (const name of MANAGED_VARS) {
          expect(vars[name], `${p.id}/${mode} ${name}`).toBeTruthy();
        }
      }
    }
  });

  it('dark derives from slot 1/4/5, light from slot 5/3/1', () => {
    const forest = PALETTES[0] as (typeof PALETTES)[number];
    const dark = derivePaletteVars('forest', 'dark');
    expect(dark['--neu-bg']).toBe(forest.slots[0]);
    expect(dark['--neu-text']).toBe(forest.slots[4]);
    const light = derivePaletteVars('forest', 'light');
    expect(light['--neu-text']).toBe(forest.slots[0]);
    // The accent derives from the slot but may be nudged by
    // the contrast floors (forest's dark slot 4 measured
    // 3.95:1 as text) — exact equality is asserted only
    // where the slot already clears every floor (royal dark,
    // in the applyPalette test below).
  });

  it('every text/background pair in every palette clears 4.5:1', () => {
    // WCAG AA for normal text, computed independently here:
    // the derivation's floors exist because accent2 danger
    // hues measured as low as 1.77:1 as error text on the
    // light background, and the fixed warning/success
    // constants failed on essentially every light palette.
    const lum = (hex: string) => {
      const n = parseInt(hex.replace('#', ''), 16);
      const lin = (v: number) => {
        const s = v / 255;
        return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
      };
      return (
        0.2126 * lin((n >> 16) & 255) +
        0.7152 * lin((n >> 8) & 255) +
        0.0722 * lin(n & 255)
      );
    };
    const ratio = (a: string, b: string) => {
      const [hi, lo] = lum(a) >= lum(b) ? [lum(a), lum(b)] : [lum(b), lum(a)];
      return (hi + 0.05) / (lo + 0.05);
    };
    for (const p of PALETTES) {
      for (const mode of ['light', 'dark'] as const) {
        const v = derivePaletteVars(p.id, mode);
        const bg = v['--neu-bg'] as string;
        const pairs: Array<[string, string, string]> = [
          ['text', v['--neu-text'] as string, bg],
          ['muted', v['--neu-text-muted'] as string, bg],
          ['subtle', v['--neu-text-subtle'] as string, bg],
          ['accent as text', v['--neu-accent'] as string, bg],
          ['danger as text', v['--neu-danger'] as string, bg],
          ['warning as text', v['--neu-warning'] as string, bg],
          ['success as text', v['--neu-success'] as string, bg],
          ['on-accent', v['--neu-on-accent'] as string, v['--neu-accent'] as string],
          ['on-danger', v['--neu-on-danger'] as string, v['--neu-danger'] as string],
        ];
        for (const [label, fg, back] of pairs) {
          expect(ratio(fg, back), `${p.id}/${mode} ${label}`).toBeGreaterThanOrEqual(4.5);
        }
      }
    }
  });

  it('applyPalette sets inline vars and classic clears them all', () => {
    // Minimal document stub: applyPalette only touches
    // documentElement.style's three property methods.
    const store = new Map<string, string>();
    const style = {
      setProperty: (k: string, v: string) => void store.set(k, v),
      removeProperty: (k: string) => void store.delete(k),
      getPropertyValue: (k: string) => store.get(k) ?? '',
    };
    const g = globalThis as unknown as { document?: unknown };
    const had = 'document' in g;
    const prev = g.document;
    g.document = { documentElement: { style } };
    try {
      applyPalette('royal', 'dark');
      expect(style.getPropertyValue('--neu-accent')).toBe('#60A5FA');
      applyPalette(CLASSIC_ID, 'dark');
      for (const name of MANAGED_VARS) {
        expect(style.getPropertyValue(name)).toBe('');
      }
    } finally {
      if (had) g.document = prev;
      else delete g.document;
    }
  });
});
