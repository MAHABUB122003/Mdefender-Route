import { useState } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";
import { ArrowLeft, ArrowRight, ShieldCheck } from "lucide-react";
import { AuthHeading, AuthLayout } from "../../components/auth/AuthLayout";
import { Alert, Field, TextInput } from "../../components/auth/Field";
import { Button } from "../../components/ui/Button";
import { useAuth } from "../../lib/auth";

export function TwoFactor() {
  const location = useLocation();
  const navigate = useNavigate();
  const { status, completeMfa } = useAuth();

  const tempToken = location.state?.tempToken;
  const [code, setCode] = useState("");
  const [recovery, setRecovery] = useState(false);
  const [error, setError] = useState(null);
  const [submitting, setSubmitting] = useState(false);

  if (status === "authenticated") return <Navigate to="/app" replace />;
  if (!tempToken) return <Navigate to="/signin" replace />;

  const submit = async (event) => {
    event.preventDefault();
    if (code.trim().length < 6) {
      setError(recovery ? "Enter one of your recovery codes." : "Enter the six-digit code.");
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      await completeMfa(tempToken, code.trim());
      navigate("/app", { replace: true });
    } catch (apiError) {
      setError(apiError.message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthLayout
      footer={
        <>
          Lost your device?{" "}
          <a
            href="mailto:support@mdefenderroute.com"
            className="text-ink underline underline-offset-4"
          >
            Contact support
          </a>
        </>
      }
    >
      <span className="grid size-11 place-items-center rounded-full bg-paper-raised ring-1 ring-line">
        <ShieldCheck size={19} className="text-ink" strokeWidth={1.7} />
      </span>

      <AuthHeading
        eyebrow="Two-factor authentication"
        title="One more check."
        lead={
          recovery
            ? "Enter one of the recovery codes you saved when you enabled two-factor."
            : "Enter the six-digit code from your authenticator app."
        }
      />

      <form onSubmit={submit} className="mt-7" noValidate>
        {error ? (
          <div className="mb-5">
            <Alert title="That did not work">{error}</Alert>
          </div>
        ) : null}

        <Field
          label={recovery ? "Recovery code" : "Authentication code"}
          htmlFor="code"
          hint={recovery ? "example: 4f2a-91c3" : "rotates every 30 seconds"}
        >
          <TextInput
            id="code"
            inputMode={recovery ? "text" : "numeric"}
            autoComplete="one-time-code"
            autoFocus
            placeholder={recovery ? "xxxx-xxxx" : "000000"}
            value={code}
            onChange={(event) => setCode(event.target.value)}
            className={
              recovery
                ? "font-mono tracking-[0.08em]"
                : "text-center font-mono text-[1.125rem] tracking-[0.4em]"
            }
          />
        </Field>

        <Button type="submit" className="mt-6 w-full" loading={submitting}>
          {submitting ? "Verifying…" : "Verify and sign in"}
          {submitting ? null : <ArrowRight size={15} aria-hidden="true" />}
        </Button>
      </form>

      <div className="mt-6 flex flex-col gap-3">
        <button
          type="button"
          onClick={() => {
            setRecovery((value) => !value);
            setCode("");
            setError(null);
          }}
          className="text-left text-[0.8125rem] text-muted underline decoration-line-strong underline-offset-4 transition-colors hover:text-ink"
        >
          {recovery ? "Use an authenticator code instead" : "Use a recovery code"}
        </button>
        <Button to="/signin" variant="ghost" size="sm" className="justify-start px-0">
          <ArrowLeft size={14} aria-hidden="true" />
          Back to sign in
        </Button>
      </div>
    </AuthLayout>
  );
}
