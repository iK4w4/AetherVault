import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ZOOM_DEFAULT, ZOOM_MAX, ZOOM_MIN, clampZoom } from './zoom';

const holder = vi.hoisted(() => ({ setZoom: vi.fn(async (_z: number) => undefined) }));

vi.mock('@tauri-apps/api/webview', () => ({
  getCurrentWebview: () => ({ setZoom: holder.setZoom }),
}));

describe('clampZoom', () => {
  it('passes in-range values through', () => {
    expect(clampZoom(1)).toBe(1);
    expect(clampZoom(1.25)).toBe(1.25);
    expect(clampZoom(ZOOM_MIN)).toBe(ZOOM_MIN);
    expect(clampZoom(ZOOM_MAX)).toBe(ZOOM_MAX);
  });

  it('clamps out-of-range values to the bounds', () => {
    expect(clampZoom(0.1)).toBe(ZOOM_MIN);
    expect(clampZoom(3)).toBe(ZOOM_MAX);
  });

  it('falls back to the default for non-finite input', () => {
    // Stored prefs are untrusted: NaN and the infinities must
    // never reach the webview zoom call.
    expect(clampZoom(Number.NaN)).toBe(ZOOM_DEFAULT);
    expect(clampZoom(Number.POSITIVE_INFINITY)).toBe(ZOOM_DEFAULT);
    expect(clampZoom(Number.NEGATIVE_INFINITY)).toBe(ZOOM_DEFAULT);
  });
});

describe('applyZoom fallback vs live webview zoom', () => {
  let style: { fontSize: string };
  let applyZoom: (typeof import('./zoom'))['applyZoom'];

  beforeEach(async () => {
    vi.resetModules();
    holder.setZoom = vi.fn(async (_z: number) => undefined);
    style = { fontSize: '' };
    const g = globalThis as unknown as { document?: unknown };
    g.document = { documentElement: { style } };
    ({ applyZoom } = await import('./zoom'));
  });

  it('webview success clears any fallback font size and records the live zoom', async () => {
    style.fontSize = '20px';
    await applyZoom(1.25);
    expect(holder.setZoom).toHaveBeenCalledWith(1.25);
    expect(style.fontSize).toBe('');
  });

  it('with no live webview zoom, a failure falls back to font scaling', async () => {
    holder.setZoom = vi.fn(async (_z: number) => {
      throw new Error('webview not ready');
    });
    await applyZoom(1.5);
    expect(style.fontSize).toBe('24px');
  });

  it('a failure while a non-1 webview zoom is live does NOT stack font scaling on top', async () => {
    await applyZoom(1.25); // webview zoom 1.25 now live
    holder.setZoom = vi.fn(async (_z: number) => {
      throw new Error('transient');
    });
    await applyZoom(1.5);
    // Neutralize-to-1 also failed, so the fallback is skipped
    // rather than multiplying 1.25 × font scaling.
    expect(style.fontSize).toBe('');
  });

  it('when neutralizing the live zoom succeeds, the font fallback applies cleanly', async () => {
    await applyZoom(1.25);
    holder.setZoom = vi.fn(async (z: number) => {
      if (z === 1) return undefined;
      throw new Error('transient');
    });
    await applyZoom(1.5);
    expect(style.fontSize).toBe('24px');
  });
});
