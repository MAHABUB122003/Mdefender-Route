import { Component } from "react";
import { Button } from "../components/ui/Button";

export class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { error: null };
  }

  static getDerivedStateFromError(error) {
    return { error };
  }

  componentDidCatch(error, info) {
    // A real deployment ships this to the error tracker; keep the console for now.
    console.error("Unhandled UI error", error, info?.componentStack);
  }

  render() {
    if (!this.state.error) return this.props.children;

    return (
      <div className="flex min-h-screen items-center justify-center bg-paper px-6">
        <div className="max-w-[440px] text-center">
          <p className="font-mono text-[0.625rem] uppercase tracking-[0.16em] text-faint">
            Something broke
          </p>
          <h1 className="mt-3 text-[1.5rem] font-medium tracking-[-0.02em] text-ink">
            This view failed to render.
          </h1>
          <p className="mt-3 text-[0.875rem] leading-relaxed text-muted">
            Nothing was changed on your account. Reload to try again; if it keeps
            happening, the error is logged in the browser console.
          </p>
          <div className="mt-6 flex justify-center gap-2">
            <Button size="md" onClick={() => window.location.reload()}>
              Reload
            </Button>
            <Button size="md" variant="secondary" to="/">
              Back to site
            </Button>
          </div>
          <p className="mt-4 break-words font-mono text-[0.625rem] text-faint">
            {this.state.error.message}
          </p>
        </div>
      </div>
    );
  }
}
