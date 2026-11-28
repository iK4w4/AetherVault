import { getCurrentWebview } from '@tauri-apps/api/webview';

/**
 * Interface zoom, rebuilt on the webview's own page zoom.
 *
 * The old mechanism set the root font size and let rem-based
 * sizing grow — but every fixed-pixel width in the UI (the
 * 250px sidebar, the 340px list) stayed behind, and CSS media
 * queries never responded, so at high zoom the desktop layout
 * simply crushed itself into a window it no longer fit.
 *
 * Page zoom is what a browser's Ctrl+plus does: EVERY length
 * scales together, viewport units and media queries included,
 * so the responsive layout adapts (panes stack) instead of
 * breaking. If the webview zoom call is unavailable, the old
 * root-font-size scaling is the fallback — and the structural
 * widths are rem-based now, so the fallback stays coherent.
 */

export const ZOOM_MIN = 0.8;
export const ZOOM_MAX = 1.5;
export const ZOOM_STEP = 0.05;
export const ZOOM_DEFAULT = 1;

export function clampZoom(z: number): number {
  if (!Number.isFinite(z)) return ZOOM_DEFAULT;
  return Math.min(ZOOM_MAX, Math.max(ZOOM_MIN, z));
}

let webviewZoomWorks: boolean | null = null;
let webviewZoomFailures = 0;
let webviewZoomLatchedAt = 0;
/** The last zoom level the webview ACCEPTED, or null when no
 * webview zoom is known to be live. The font-size fallback
 * must never be applied on top of a live non-1 webview zoom —
 * the two multiply, so one transient setZoom failure after a
 * successful apply used to double-zoom the whole app. */
let webviewZoomLive: number | null = null;

/** The fallback latch used to be permanent for the session:
 * three failures during a shaky startup (webview not ready
 * yet) silently degraded zoom to root-font-size scaling
 * until the app restarted. The latch now expires — after
 * 30 s the next committed change re-probes the webview path
 * once, and only a fresh failure re-latches it. */
const LATCH_RETRY_MS = 30_000;

/** Apply a zoom level. No persistence — callers own saving.
 * Called once per committed change, never per drag tick:
 * the slider drafts locally during a drag and commits at
 * release, because this call rescales the whole app —
 * including the slider itself — and doing it mid-drag sets
 * up a feedback loop that makes careful moves fight back. */
export async function applyZoom(z: number): Promise<void> {
  const zoom = clampZoom(z);
  if (webviewZoomWorks === false && Date.now() - webviewZoomLatchedAt > LATCH_RETRY_MS) {
    webviewZoomWorks = null;
    webviewZoomFailures = 0;
  }
  if (webviewZoomWorks !== false) {
    try {
      await getCurrentWebview().setZoom(zoom);
      webviewZoomWorks = true;
      webviewZoomFailures = 0;
      webviewZoomLive = zoom;
      // Page zoom scales rem too; a leftover root font size
      // from the fallback would double-apply.
      document.documentElement.style.fontSize = '';
      return;
    } catch {
      // One transient failure must not latch the degraded
      // fallback for the whole session: give up on the
      // webview path only after 3 consecutive failures.
      webviewZoomFailures += 1;
      if (webviewZoomFailures >= 3) {
        webviewZoomWorks = false;
        webviewZoomLatchedAt = Date.now();
      }
    }
  }
  // The font fallback may only run when no non-1 webview zoom
  // is live (see webviewZoomLive). If one is, first try to
  // neutralize it back to 1; if even that fails, skip the
  // fallback this call rather than stack the two scalings —
  // the next committed change retries.
  if (webviewZoomLive !== null && webviewZoomLive !== 1) {
    try {
      await getCurrentWebview().setZoom(1);
      webviewZoomLive = null;
    } catch {
      return;
    }
  }
  document.documentElement.style.fontSize = `${16 * zoom}px`;
}
