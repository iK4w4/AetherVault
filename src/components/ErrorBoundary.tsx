import React from 'react';

interface ErrorBoundaryState {
  hasError: boolean;
  errorText: string;
}

/**
 * Last-resort error boundary around the app shell. If a render throws
 * (e.g. malformed vault data slipped past normalization), the user gets
 * a recovery screen instead of a blank window.
 */
export class ErrorBoundary extends React.Component<
  React.PropsWithChildren,
  ErrorBoundaryState
> {
  state: ErrorBoundaryState = { hasError: false, errorText: '' };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { hasError: true, errorText: error?.message || String(error) };
  }

  componentDidCatch(error: Error) {
    // The error is kept on the recovery screen (below) so it
    // can be read and reported — previously it went nowhere
    // at all, and a deterministic render error could only be
    // described as "it crashed".
    this.setState({ errorText: error?.message || String(error) });
  }

  private resetDevicePreferences = () => {
    // A corrupt device preference (theme/palette/zoom in
    // localStorage) is one of the few deterministic causes
    // that would make Reload loop forever on this screen.
    // Clearing them gives the reload a genuinely clean start.
    try {
      localStorage.removeItem('aethervault_theme_pref');
      localStorage.removeItem('aethervault_palette_pref');
      localStorage.removeItem('aethervault_zoom_pref');
    } catch {
      // Ignore storage errors; reload anyway.
    }
    window.location.reload();
  };

  render() {
    if (!this.state.hasError) return this.props.children;
    return (
      <div className="h-screen w-screen bg-[var(--neu-bg)] text-[var(--neu-text)] flex items-center justify-center p-6">
        <div className="neu-raised rounded-[22px] p-8 max-w-md w-full text-center space-y-3">
          <h1 className="text-lg font-bold">Something went wrong</h1>
          <p className="text-sm text-[var(--neu-text-muted)] leading-relaxed">
            The app hit an unexpected error. Your vault file was not changed.
            Reloading usually fixes it.
          </p>
          {this.state.errorText && (
            <p className="text-xs font-mono text-[var(--neu-danger)] break-words">
              {this.state.errorText}
            </p>
          )}
          <div className="flex flex-wrap items-center justify-center gap-2.5 pt-1">
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="neu-btn-primary px-5 h-11 rounded-[14px] text-xs font-semibold"
            >
              Reload the app
            </button>
            <button
              type="button"
              onClick={this.resetDevicePreferences}
              className="neu-btn px-5 h-11 rounded-[14px] text-xs font-semibold"
            >
              Reset appearance settings &amp; reload
            </button>
          </div>
        </div>
      </div>
    );
  }
}
