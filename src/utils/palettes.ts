import type { ThemeMode } from '../types/vault';

/**
 * Color palettes — sixteen palette stacks. A palette is
 * six hexes in stack order, and one mapping turns a palette +
 * mode into the full token set, so palettes cannot drift
 * apart. AetherVault's tokens are the neumorphic --neu-* set,
 * including the shadow strings — the raised/inset shadows are
 * rebuilt from the palette's own dark/light shades, so the
 * tactile depth follows the colors.
 *
 * Slot roles (top → bottom of the source stacks):
 *   1 deep base → dark background; light-mode ink
 *   2 raised    → dark surface family
 *   3 mid       → light-mode accent
 *   4 accent-lt → dark-mode accent
 *   5 pale      → dark-mode text; light-mode surface tint
 *   6 dual      → a second accent in six stacks ("accent2"),
 *                 a slate in the other ten. An accent2 slot 6
 *                 doubles as the palette's danger color.
 *
 * 'classic' is the app's original indigo theme: it is NOT
 * derived — applying it removes every inline override and the
 * stylesheet's own :root / .dark values rule, byte for byte
 * the look the app shipped with.
 */

export interface PaletteStack {
  id: string;
  name: string;
  slots: [string, string, string, string, string, string];
  slot6: 'accent2' | 'slate';
}

export const CLASSIC_ID = 'classic';

export const PALETTES: PaletteStack[] = [
  { id: 'forest', name: 'Forest', slots: ['#0F1F17', '#1E3A2E', '#3E5A3F', '#6B7F67', '#C7CBB8', '#3D4337'], slot6: 'slate' },
  { id: 'ember', name: 'Amber Navy', slots: ['#0B132B', '#1C2541', '#3A506B', '#5BC0DE', '#F4D6B0', '#D97706'], slot6: 'accent2' },
  { id: 'sage', name: 'Sage Gold', slots: ['#0B0F0D', '#1F2A1F', '#3E5A3F', '#8CA98C', '#D9C7A3', '#B08D57'], slot6: 'accent2' },
  { id: 'lagoon', name: 'Lagoon', slots: ['#0A0F14', '#0F3D3E', '#2E6F73', '#7FB3B8', '#EADCC8', '#C6601F'], slot6: 'accent2' },
  { id: 'ultraviolet', name: 'Ultraviolet', slots: ['#1A0F2E', '#3B1B4F', '#7A2E6F', '#D6598F', '#F4D7D4', '#FF6B6B'], slot6: 'accent2' },
  { id: 'indigo', name: 'Indigo Amber', slots: ['#1A1A1F', '#2D2B55', '#6A5ACD', '#A678B9', '#F0D9B5', '#F4A62A'], slot6: 'accent2' },
  { id: 'graphite', name: 'Graphite Pink', slots: ['#121212', '#1F2937', '#334155', '#64748B', '#F1F5F9', '#EC4899'], slot6: 'accent2' },
  { id: 'violet', name: 'Violet', slots: ['#0E0B1D', '#2A1E4D', '#5A3B8C', '#8B7CC7', '#C9C2E3', '#3A3A52'], slot6: 'slate' },
  { id: 'bronze', name: 'Bronze', slots: ['#1A120E', '#3A2418', '#6B4A2E', '#A88462', '#D5C4AE', '#4A4A46'], slot6: 'slate' },
  { id: 'teal', name: 'Deep Teal', slots: ['#0B3D3B', '#0E6860', '#14B8A6', '#99F6E4', '#E6FFFB', '#C0FBF0'], slot6: 'slate' },
  { id: 'mist', name: 'Mist Slate', slots: ['#191D23', '#2F3A41', '#57707A', '#7B919C', '#989DAA', '#C5BAC4'], slot6: 'slate' },
  { id: 'lavender', name: 'Lavender', slots: ['#0D0B2D', '#282177', '#5B4BFF', '#A78BFA', '#E6E0FF', '#C7B6FD'], slot6: 'slate' },
  { id: 'royal', name: 'Royal Blue', slots: ['#0B1F3B', '#143779', '#2563EB', '#60A5FA', '#DBEAFE', '#9EC8FC'], slot6: 'slate' },
  { id: 'tangerine', name: 'Tangerine', slots: ['#1F1D2B', '#6D3E1C', '#FF7A00', '#FFA94D', '#FFE4C7', '#FFC78A'], slot6: 'slate' },
  { id: 'amethyst', name: 'Amethyst', slots: ['#5B21B6', '#6C36CC', '#8B5CF6', '#C7B3FF', '#EDE9FE', '#DACEFF'], slot6: 'slate' },
  { id: 'rose', name: 'Rose', slots: ['#6D0D3F', '#99225F', '#EC4899', '#F9A8D4', '#FCE7F3', '#FBC8E4'], slot6: 'slate' },
];

/** Display swatches for the Classic card (its real key colors). */
export const CLASSIC_SWATCH = ['#e5e9f0', '#c3c9d4', '#4b67e6', '#6c87ff', '#5a6578', '#1b2230'];

export function isPaletteId(id: string | undefined): boolean {
  return id === CLASSIC_ID || PALETTES.some((p) => p.id === id);
}

function paletteById(id: string): PaletteStack {
  return PALETTES.find((p) => p.id === id) ?? (PALETTES[0] as PaletteStack);
}

// --- color helpers ----------------------------------------

function hexToRgb(hex: string): [number, number, number] {
  const h = hex.replace('#', '').trim();
  const v = h.length === 3 ? h.split('').map((c) => c + c).join('') : h;
  if (!/^[0-9a-fA-F]{6}$/.test(v)) return [0, 0, 0];
  const n = parseInt(v, 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

function rgbToHex(r: number, g: number, b: number): string {
  const c = (x: number) => Math.max(0, Math.min(255, Math.round(x))).toString(16).padStart(2, '0');
  return `#${c(r)}${c(g)}${c(b)}`;
}

function mixHex(a: string, b: string, t: number): string {
  const [r1, g1, b1] = hexToRgb(a);
  const [r2, g2, b2] = hexToRgb(b);
  return rgbToHex(r1 + (r2 - r1) * t, g1 + (g2 - g1) * t, b1 + (b2 - b1) * t);
}

function hexToRgba(hex: string, alpha: number): string {
  const [r, g, b] = hexToRgb(hex);
  return `rgba(${r}, ${g}, ${b}, ${alpha})`;
}

function luminance(hex: string): number {
  const [r, g, b] = hexToRgb(hex);
  const lin = (v: number) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}

function contrastRatio(a: string, b: string): number {
  const la = luminance(a);
  const lb = luminance(b);
  const [hi, lo] = la >= lb ? [la, lb] : [lb, la];
  return (hi + 0.05) / (lo + 0.05);
}

/** Black or white text for a background, by real contrast. */
function bestOnAccent(bg: string): string {
  return contrastRatio(bg, '#ffffff') >= contrastRatio(bg, '#14181f') ? '#ffffff' : '#14181f';
}

/** Nudge a color away from `bg`'s luminance until it reaches
 * the contrast floor against `bg` (or the step budget runs
 * out). The semantic colors are read AS TEXT on the
 * background — caps-lock warnings, error lines, TOTP state —
 * and a mid-bright accent hue can be a fine button fill while
 * being illegible as text (amber on near-white measured
 * 1.77:1 before this floor existed). */
function ensureContrast(fg: string, bg: string, floor: number): string {
  if (contrastRatio(fg, bg) >= floor) return fg;
  const toward = luminance(bg) > 0.35 ? '#000000' : '#ffffff';
  let out = fg;
  for (let i = 0; i < 24; i++) {
    out = mixHex(out, toward, 0.08);
    if (contrastRatio(out, bg) >= floor) break;
  }
  return out;
}

/** Nudge an accent/danger color until it clears the floor
 * BOTH ways it is used: as text on the background, and as a
 * button fill under its best black-or-white label. The two
 * uses pull in opposite directions for mid-luminance hues
 * (a slate blue on a near-black background needs to be
 * LIGHTER as text but DARKER under a white label), so the
 * floors can't be applied one at a time — the second would
 * undo the first. Moving steadily away from the
 * background's luminance satisfies both: the label flips
 * from white to near-black as the fill lightens, and past
 * the small dead zone around the crossover both ratios
 * clear 4.5 together. */
function ensureAccentContrast(fill: string, bg: string): string {
  const ok = (c: string) =>
    contrastRatio(c, bg) >= 4.5 && contrastRatio(c, bestOnAccent(c)) >= 4.5;
  if (ok(fill)) return fill;
  const toward = luminance(bg) > 0.35 ? '#000000' : '#ffffff';
  let out = fill;
  for (let i = 0; i < 40; i++) {
    out = mixHex(out, toward, 0.07);
    if (ok(out)) break;
  }
  return out;
}

// --- derivation ---------------------------------------------

export const MANAGED_VARS = [
  '--neu-bg',
  '--neu-surface',
  '--neu-surface-alt',
  '--neu-text',
  '--neu-text-muted',
  '--neu-text-subtle',
  '--neu-accent',
  '--neu-accent-hover',
  '--neu-accent-soft',
  '--neu-on-accent',
  '--neu-danger',
  '--neu-on-danger',
  '--neu-warning',
  '--neu-success',
  '--neu-divider',
  '--neu-shadow-raised',
  '--neu-shadow-raised-sm',
  '--neu-shadow-raised-xs',
  '--neu-shadow-inset',
  '--neu-shadow-inset-sm',
  '--neu-shadow-btn-primary',
  '--neu-shadow-btn-primary-active',
] as const;

function shadowSet(shadowDark: string, shadowLight: string, accent: string): Record<string, string> {
  return {
    '--neu-shadow-raised': `7px 7px 16px ${shadowDark}, -7px -7px 16px ${shadowLight}`,
    '--neu-shadow-raised-sm': `4px 4px 9px ${shadowDark}, -4px -4px 9px ${shadowLight}`,
    '--neu-shadow-raised-xs': `2px 2px 5px ${shadowDark}, -2px -2px 5px ${shadowLight}`,
    '--neu-shadow-inset': `inset 4px 4px 8px ${shadowDark}, inset -4px -4px 8px ${shadowLight}`,
    '--neu-shadow-inset-sm': `inset 2px 2px 5px ${shadowDark}, inset -2px -2px 5px ${shadowLight}`,
    '--neu-shadow-btn-primary': `5px 5px 11px ${shadowDark}, -5px -5px 11px ${shadowLight}, inset 1px 1px 2px rgba(255, 255, 255, 0.3)`,
    '--neu-shadow-btn-primary-active': `inset 3px 3px 7px ${mixHex(accent, '#000000', 0.3)}, inset -2px -2px 5px ${mixHex(accent, '#ffffff', 0.28)}`,
  };
}

export function derivePaletteVars(id: string, mode: ThemeMode): Record<string, string> {
  // 'classic' (and any unknown id) has NO derived vars — the
  // stylesheet's own values rule. paletteById's Forest
  // fallback used to make a direct derivePaletteVars(
  // 'classic') call silently return Forest's tokens; only
  // applyPalette's guard kept that latent. Guard here, at
  // the function that owns the derivation.
  if (!isPaletteId(id) || id === CLASSIC_ID) return {};
  const palette = paletteById(id);
  const [s1, s2, s3, s4, s5, s6] = palette.slots;
  const danger =
    palette.slot6 === 'accent2' ? s6 : mode === 'dark' ? '#f06670' : '#d43d48';

  if (mode === 'dark') {
    const bg = s1;
    // Contrast floors (see ensureContrast): the accent is
    // also link/label text on the background, and the fixed
    // slate danger failed as text on the lightest dark
    // backgrounds (violet-family stacks).
    const accent = ensureAccentContrast(s4, bg);
    const dangerText = ensureAccentContrast(danger, bg);
    return {
      '--neu-bg': bg,
      '--neu-surface': bg,
      '--neu-surface-alt': mixHex(s1, s2, 0.45),
      '--neu-text': s5,
      '--neu-text-muted': ensureContrast(mixHex(s5, s4, 0.3), bg, 4.5),
      '--neu-text-subtle': ensureContrast(mixHex(s5, s4, 0.55), bg, 4.5),
      '--neu-accent': accent,
      '--neu-accent-hover': mixHex(accent, '#ffffff', 0.14),
      '--neu-accent-soft': hexToRgba(accent, 0.16),
      '--neu-on-accent': bestOnAccent(accent),
      '--neu-danger': dangerText,
      '--neu-on-danger': bestOnAccent(dangerText),
      '--neu-warning': ensureContrast('#eab04e', bg, 4.5),
      '--neu-success': ensureContrast('#39bd80', bg, 4.5),
      '--neu-divider': hexToRgba(s5, 0.09),
      ...shadowSet(mixHex(bg, '#000000', 0.38), mixHex(bg, '#ffffff', 0.075), accent),
    };
  }

  const bg = mixHex(s5, '#ffffff', 0.55);
  // Same floors in light mode — this is where they bite
  // hardest: every accent2 stack's danger hue, and the fixed
  // warning/success constants, failed as text on the
  // near-white background before the floors existed.
  const accent = ensureAccentContrast(s3, bg);
  const dangerText = ensureAccentContrast(danger, bg);
  return {
    '--neu-bg': bg,
    '--neu-surface': bg,
    '--neu-surface-alt': mixHex(bg, '#ffffff', 0.5),
    '--neu-text': s1,
    '--neu-text-muted': ensureContrast(mixHex(s3, s1, 0.35), bg, 4.5),
    '--neu-text-subtle': ensureContrast(mixHex(s1, bg, 0.45), bg, 4.5),
    '--neu-accent': accent,
    '--neu-accent-hover': mixHex(accent, '#000000', 0.1),
    '--neu-accent-soft': hexToRgba(accent, 0.13),
    '--neu-on-accent': bestOnAccent(accent),
    '--neu-danger': dangerText,
    '--neu-on-danger': bestOnAccent(dangerText),
    '--neu-warning': ensureContrast('#c47614', bg, 4.5),
    '--neu-success': ensureContrast('#168652', bg, 4.5),
    '--neu-divider': hexToRgba(s1, 0.16),
    ...shadowSet(mixHex(bg, s1, 0.2), '#ffffff', accent),
  };
}

/**
 * Apply a palette + mode to the document. 'classic' (or an
 * unknown id) clears every managed inline variable so the
 * stylesheet's own theme values apply untouched.
 */
export function applyPalette(id: string, mode: ThemeMode): void {
  const root = document.documentElement;
  if (!isPaletteId(id) || id === CLASSIC_ID) {
    for (const name of MANAGED_VARS) root.style.removeProperty(name);
    return;
  }
  const vars = derivePaletteVars(id, mode);
  for (const name of MANAGED_VARS) {
    const value = vars[name];
    if (value) root.style.setProperty(name, value);
  }
}
