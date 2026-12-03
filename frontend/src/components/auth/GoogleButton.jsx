import { useEffect, useRef, useState } from "react";
import { Button } from "../ui/Button";

const SCRIPT_ID = "google-identity-services";

function GoogleMark() {
  return (
    <svg viewBox="0 0 18 18" className="size-[15px]" aria-hidden="true">
      <path
        fill="#4285F4"
        d="M17.64 9.2c0-.64-.06-1.25-.16-1.84H9v3.48h4.84a4.14 4.14 0 0 1-1.8 2.72v2.26h2.92a8.78 8.78 0 0 0 2.68-6.62Z"
      />
      <path
        fill="#34A853"
        d="M9 18a8.6 8.6 0 0 0 5.96-2.18l-2.92-2.26a5.4 5.4 0 0 1-8.04-2.84H.96v2.33A9 9 0 0 0 9 18Z"
      />
      <path
        fill="#FBBC05"
        d="M3.96 10.72a5.4 5.4 0 0 1 0-3.44V4.95H.96a9 9 0 0 0 0 8.1l3-2.33Z"
      />
      <path
        fill="#EA4335"
        d="M9 3.58c1.32 0 2.5.45 3.44 1.35l2.58-2.59A9 9 0 0 0 .96 4.95l3 2.33A5.4 5.4 0 0 1 9 3.58Z"
      />
    </svg>
  );
}

export function GoogleButton({ onCredential, onUnavailable, label = "Continue with Google" }) {
  const clientId = import.meta.env.VITE_GOOGLE_CLIENT_ID ?? "";
  const [ready, setReady] = useState(false);
  const initialised = useRef(false);

  useEffect(() => {
    if (!clientId || initialised.current) return;

    const existing = document.getElementById(SCRIPT_ID);
    const script = existing ?? document.createElement("script");

    const init = () => {
      if (!window.google?.accounts?.id) return;
      window.google.accounts.id.initialize({
        client_id: clientId,
        callback: (response) => onCredential?.(response.credential),
        ux_mode: "popup",
      });
      initialised.current = true;
      setReady(true);
    };

    if (existing) {
      init();
      return;
    }

    script.id = SCRIPT_ID;
    script.src = "https://accounts.google.com/gsi/client";
    script.async = true;
    script.defer = true;
    script.onload = init;
    script.onerror = () => setReady(false);
    document.head.appendChild(script);
  }, [clientId, onCredential]);

  const handleClick = () => {
    if (!clientId) {
      onUnavailable?.(
        "Google sign-in is not configured on this deployment yet. Use email and password, or set VITE_GOOGLE_CLIENT_ID.",
      );
      return;
    }
    if (!ready) {
      onUnavailable?.("Google is still loading. Try again in a moment.");
      return;
    }
    window.google.accounts.id.prompt();
  };

  return (
    <Button type="button" variant="secondary" onClick={handleClick} className="w-full">
      <GoogleMark />
      {label}
    </Button>
  );
}

export function AuthDivider({ children = "or" }) {
  return (
    <div className="flex items-center gap-3">
      <span className="h-px flex-1 bg-line" />
      <span className="font-mono text-[0.5625rem] uppercase tracking-[0.14em] text-faint">
        {children}
      </span>
      <span className="h-px flex-1 bg-line" />
    </div>
  );
}
