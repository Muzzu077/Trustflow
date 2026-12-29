import React from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';

export default class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error) {
    return {
      hasError: true,
      message: error?.message || 'An unexpected rendering error occurred.',
    };
  }

  componentDidCatch(error, info) {
    // Keep console error for diagnostics without leaking sensitive state to UI
    console.error('[TrustFlow ErrorBoundary]', error, info?.componentStack);
  }

  handleReload = () => {
    this.setState({ hasError: false, message: '' });
    window.location.reload();
  };

  render() {
    if (this.state.hasError) {
      return (
        <div style={{
          minHeight: '60vh',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          padding: 32,
          fontFamily: 'var(--font-body, system-ui, sans-serif)',
        }}>
          <div style={{
            maxWidth: 480,
            width: '100%',
            padding: 28,
            borderRadius: 'var(--radius-lg, 12px)',
            background: 'var(--bg-elevated, #161B22)',
            border: '1px solid var(--border-mid, rgba(255,255,255,0.12))',
            color: 'var(--text-primary, #E6EDF3)',
            textAlign: 'center',
          }}>
            <AlertTriangle size={28} style={{ color: 'var(--accent-red, #DC2626)', marginBottom: 12 }} />
            <h2 style={{ margin: '0 0 8px', fontSize: '1.25rem' }}>Something went wrong</h2>
            <p style={{ margin: '0 0 18px', fontSize: '0.86rem', color: 'var(--text-secondary, #9CA3AF)', lineHeight: 1.5 }}>
              {this.state.message}
            </p>
            <button
              type="button"
              className="btn btn-primary"
              onClick={this.handleReload}
              style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}
            >
              <RefreshCw size={14} /> Reload Application
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
