// frontend/src/components/ErrorBoundary.jsx
import React from 'react';
import { AlertIcon } from './Icons.jsx';

export default class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, errorMessage: '' };
  }

  static getDerivedStateFromError(error) {
    return {
      hasError: true,
      errorMessage: error?.message || 'Unexpected rendering failure.'
    };
  }

  componentDidCatch(error, info) {
    console.error('SecureChain UI ErrorBoundary caught:', error, info);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-paper text-ink flex items-center justify-center p-6">
          <div className="ledger-panel max-w-md w-full p-6 space-y-4 border-crimson/35">
            <div className="flex items-center gap-2.5 text-crimson-ink">
              <AlertIcon className="w-5 h-5" />
              <h1 className="text-base font-semibold">Application Recovery Required</h1>
            </div>
            <p className="text-xs text-ink-secondary leading-relaxed">
              The interface encountered an unexpected state error: {this.state.errorMessage}
            </p>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="w-full py-2 px-4 bg-pine hover:bg-pine-hover text-on-accent rounded-sm text-xs font-medium"
            >
              Reload Interface
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
