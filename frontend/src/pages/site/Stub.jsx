import { Link, useLocation } from "react-router-dom";
import { ArrowLeft } from "lucide-react";
import { Button } from "../../components/ui/Button";
import { SectionLabel } from "../../components/ui/SectionLabel";

const copy = {
  "/signin": {
    label: "Authentication",
    title: "Sign in is the next build step.",
    body: "The public site is complete. Account creation, Google sign-in, email verification and password recovery are implemented in Phase 2 together with the FastAPI authentication service.",
  },
  "/signup": {
    label: "Authentication",
    title: "Create account is the next build step.",
    body: "Registration, Google OAuth, email verification and the router onboarding flow land in Phase 2. Everything you can read on this site ships first.",
  },
  "/status": {
    label: "Platform",
    title: "System status.",
    body: "A public status page with resolver availability by region ships with the resolver service in Phase 4.",
  },
};

export function Stub() {
  const { pathname } = useLocation();
  const content = copy[pathname] ?? {
    label: "In progress",
    title: "This page is being built.",
    body: "It is part of the current phase and will appear as the build progresses.",
  };

  return (
    <div className="u-container flex min-h-[70vh] flex-col justify-center py-24">
      <SectionLabel>{content.label}</SectionLabel>
      <h1 className="mt-6 max-w-[18ch] text-display-l">{content.title}</h1>
      <p className="mt-6 max-w-[58ch] text-body-lg text-muted">{content.body}</p>

      <div className="mt-10 flex flex-wrap items-center gap-5">
        <Button to="/" variant="secondary">
          <ArrowLeft size={15} aria-hidden="true" />
          Back to homepage
        </Button>
        <Link
          to="/features"
          className="text-small text-muted underline decoration-line-strong underline-offset-4 transition-colors hover:text-ink"
        >
          Explore the platform
        </Link>
      </div>
    </div>
  );
}

export function NotFound() {
  return (
    <div className="u-container flex min-h-[70vh] flex-col justify-center py-24">
      <SectionLabel>404</SectionLabel>
      <h1 className="mt-6 max-w-[16ch] text-display-l">
        That lookup did not{" "}
        <em className="font-serif font-normal italic tracking-[-0.01em]">
          resolve
        </em>
        .
      </h1>
      <p className="mt-6 max-w-[52ch] text-body-lg text-muted">
        The page you asked for is not here. It may have moved, or it may not have
        been built yet.
      </p>
      <div className="mt-10 flex flex-wrap items-center gap-5">
        <Button to="/">Back to homepage</Button>
        <Link
          to="/docs"
          className="text-small text-muted underline decoration-line-strong underline-offset-4 transition-colors hover:text-ink"
        >
          Read the documentation
        </Link>
      </div>
    </div>
  );
}
