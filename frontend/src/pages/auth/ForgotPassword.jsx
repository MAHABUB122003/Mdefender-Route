import { useState } from "react";
import { Link, Navigate } from "react-router-dom";
import { ArrowLeft, ArrowRight, MailCheck } from "lucide-react";
import { AuthHeading, AuthLayout } from "../../components/auth/AuthLayout";
import { Alert, Field, TextInput } from "../../components/auth/Field";
import { Button } from "../../components/ui/Button";
import { api } from "../../lib/api";
import { useAuth } from "../../lib/auth";

const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export function ForgotPassword() {
  const { status } = useAuth();
  const [email, setEmail] = useState("");
  const [error, setError] = useState(null);
  const [formError, setFormError] = useState(null);
  const [submitting, setSubmitting] = useState(false);
  const [sent, setSent] = useState(false);

  if (status === "authenticated") {
    return <Navigate to="/app" replace />;
  }

  const submit = async (event) => {
    event.preventDefault();
    if (!emailPattern.test(email.trim())) {
      setError("Enter the email address on your account.");
      return;
    }

    setSubmitting(true);
    setFormError(null);
    try {
      await api.forgotPassword(email.trim());
      setSent(true);
    } catch (apiError) {
      setFormError(apiError.message);
    } finally {
      setSubmitting(false);
    }
  };

  if (sent) {
    return (
      <AuthLayout
        footer={
          <>
            Remembered it?{" "}
            <Link to="/signin" className="text-ink underline underline-offset-4">
              Back to sign in
            </Link>
          </>
        }
      >
        <span className="grid size-11 place-items-center rounded-full bg-signal-soft">
          <MailCheck size={19} className="text-signal" strokeWidth={1.8} />
        </span>
        <AuthHeading
          eyebrow="Check your inbox"
          title="Reset link sent."
          lead={`If an account exists for ${email.trim()}, a link is on its way. It expires in 30 minutes and works once.`}
        />
        <div className="mt-6 space-y-2.5 rounded-xs border border-line bg-paper-raised p-4 text-[0.8125rem] leading-relaxed text-muted">
          <p className="text-ink">Nothing arrived?</p>
          <p>Check the spam folder, then confirm you used the right address.</p>
          <button
            type="button"
            onClick={() => setSent(false)}
            className="text-ink underline decoration-line-strong underline-offset-4 hover:decoration-ink"
          >
            Try a different email
          </button>
        </div>
        <Button to="/signin" variant="secondary" className="mt-6 w-full">
          <ArrowLeft size={15} aria-hidden="true" />
          Back to sign in
        </Button>
      </AuthLayout>
    );
  }

  return (
    <AuthLayout
      footer={
        <>
          Remembered it?{" "}
          <Link to="/signin" className="text-ink underline underline-offset-4">
            Back to sign in
          </Link>
        </>
      }
    >
      <AuthHeading
        eyebrow="Password recovery"
        title="Forgot your password?"
        lead="Enter your account email and we will send a one-time reset link."
      />

      <form onSubmit={submit} className="mt-7" noValidate>
        {formError ? (
          <div className="mb-5">
            <Alert title="Could not send the link">{formError}</Alert>
          </div>
        ) : null}

        <Field label="Email address" htmlFor="email" error={error}>
          <TextInput
            id="email"
            type="email"
            autoComplete="email"
            placeholder="you@example.com"
            value={email}
            error={error}
            onChange={(event) => {
              setEmail(event.target.value);
              setError(null);
            }}
          />
        </Field>

        <Button type="submit" className="mt-6 w-full" loading={submitting}>
          {submitting ? "Sending…" : "Send reset link"}
          {submitting ? null : <ArrowRight size={15} aria-hidden="true" />}
        </Button>
      </form>

      <p className="mt-6 text-[0.6875rem] leading-relaxed text-faint">
        For security we show the same confirmation whether or not the address has
        an account.
      </p>
    </AuthLayout>
  );
}
