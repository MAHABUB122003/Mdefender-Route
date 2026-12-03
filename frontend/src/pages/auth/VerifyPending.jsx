import { useState } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router-dom";
import { ArrowRight, MailCheck, RefreshCw } from "lucide-react";
import { AuthHeading, AuthLayout } from "../../components/auth/AuthLayout";
import { Alert } from "../../components/auth/Field";
import { Button } from "../../components/ui/Button";
import { api } from "../../lib/api";
import { useAuth } from "../../lib/auth";

function maskEmail(email) {
  const [name, domain] = email.split("@");
  if (!domain) return email;
  const visible = name.slice(0, 2);
  return `${visible}${"•".repeat(Math.max(2, name.length - 2))}@${domain}`;
}

export function VerifyPending() {
  const location = useLocation();
  const navigate = useNavigate();
  const { user, refreshUser, status } = useAuth();

  const email = location.state?.email ?? user?.email ?? "";
  const devUrl = location.state?.devVerificationUrl ?? null;

  const [sending, setSending] = useState(false);
  const [notice, setNotice] = useState(null);
  const [error, setError] = useState(null);
  const [checking, setChecking] = useState(false);

  if (!email) return <Navigate to="/signin" replace />;

  const resend = async () => {
    setSending(true);
    setError(null);
    setNotice(null);
    try {
      await api.resendVerification(email);
      setNotice("A new verification email is on its way. It can take a minute.");
    } catch (apiError) {
      setError(apiError.message);
    } finally {
      setSending(false);
    }
  };

  const checkNow = async () => {
    if (status !== "authenticated") {
      navigate("/signin", { replace: true });
      return;
    }
    setChecking(true);
    setError(null);
    try {
      const me = await refreshUser();
      if (me.email_verified) {
        navigate("/app", { replace: true });
      } else {
        setNotice("Still not verified. Open the link in the email, then try again.");
      }
    } catch (apiError) {
      setError(apiError.message);
    } finally {
      setChecking(false);
    }
  };

  return (
    <AuthLayout
      footer={
        <>
          Wrong address?{" "}
          <Link to="/signup" className="text-ink underline underline-offset-4">
            Create a different account
          </Link>
        </>
      }
    >
      <span className="grid size-11 place-items-center rounded-full bg-signal-soft">
        <MailCheck size={19} className="text-signal" strokeWidth={1.8} />
      </span>

      <AuthHeading
        eyebrow="One step left"
        title="Check your email."
        lead={`We sent a verification link to ${maskEmail(email)}. Open it to finish setting up your account.`}
      />

      {notice ? (
        <div className="mt-5">
          <Alert tone="success">{notice}</Alert>
        </div>
      ) : null}
      {error ? (
        <div className="mt-5">
          <Alert title="Something went wrong">{error}</Alert>
        </div>
      ) : null}

      <div className="mt-6 space-y-3">
        <Button className="w-full" onClick={checkNow} loading={checking}>
          {checking ? "Checking…" : "I have verified my email"}
          {checking ? null : <ArrowRight size={15} aria-hidden="true" />}
        </Button>

        <Button variant="secondary" className="w-full" onClick={resend} loading={sending}>
          <RefreshCw size={14} aria-hidden="true" />
          {sending ? "Sending…" : "Resend verification email"}
        </Button>
      </div>

      {devUrl ? (
        <div className="mt-6 rounded-xs border border-dashed border-line-strong bg-paper-raised p-4">
          <p className="font-mono text-[0.5625rem] uppercase tracking-[0.12em] text-faint">
            Development mode
          </p>
          <p className="mt-2 text-[0.75rem] leading-relaxed text-muted">
            Email delivery is not configured locally, so the API returned the link
            directly.
          </p>
          <a
            href={new URL(devUrl).pathname + new URL(devUrl).search}
            className="mt-3 inline-flex text-[0.75rem] text-ink underline decoration-line-strong underline-offset-4 hover:decoration-ink"
          >
            Open verification link
          </a>
        </div>
      ) : null}

      <p className="mt-6 text-[0.6875rem] leading-relaxed text-faint">
        The link expires in 24 hours. You can keep using the dashboard, but you
        will need to verify before adding a network.
      </p>
    </AuthLayout>
  );
}
