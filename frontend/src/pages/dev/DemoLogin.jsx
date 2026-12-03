import { useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { useAuth } from "../../lib/auth";

/**
 * Development-only convenience: signs in with the demo account from
 * VITE_DEMO_EMAIL / VITE_DEMO_PASSWORD. The route is only registered when
 * `import.meta.env.DEV` is true, so it never exists in a production build.
 */
export function DemoLogin() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const next = params.get("next") || "/app";

  const email = import.meta.env.VITE_DEMO_EMAIL;
  const password = import.meta.env.VITE_DEMO_PASSWORD;

  const [message, setMessage] = useState(() =>
    email && password
      ? "Signing in…"
      : "Set VITE_DEMO_EMAIL and VITE_DEMO_PASSWORD in .env.local to use this shortcut.",
  );

  useEffect(() => {
    if (!email || !password) return;

    login(email, password)
      .then((result) => {
        if (result.mfaRequired) {
          navigate("/two-factor", { state: { tempToken: result.tempToken } });
        } else {
          navigate(next, { replace: true });
        }
      })
      .catch((error) => setMessage(error.message));
  }, [email, password, login, navigate, next]);

  return (
    <div className="flex min-h-screen items-center justify-center bg-paper px-6">
      <div className="max-w-[420px] text-center">
        <p className="font-mono text-[0.625rem] uppercase tracking-[0.16em] text-faint">Dev</p>
        <p className="mt-3 text-[0.875rem] leading-relaxed text-muted">{message}</p>
      </div>
    </div>
  );
}
