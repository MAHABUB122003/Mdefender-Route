import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ArrowRight, KeyRound } from "lucide-react";
import { AuthHeading, AuthLayout } from "../../components/auth/AuthLayout";
import { Alert, Field, PasswordInput } from "../../components/auth/Field";
import { PasswordStrength } from "../../components/auth/PasswordStrength";
import { scorePassword } from "../../lib/password";
import { Button } from "../../components/ui/Button";
import { api } from "../../lib/api";

export function ResetPassword() {
  const [params] = useSearchParams();
  const token = params.get("token") ?? "";

  const [values, setValues] = useState({ password: "", confirm: "" });
  const [errors, setErrors] = useState({});
  const [formError, setFormError] = useState(null);
  const [submitting, setSubmitting] = useState(false);
  const [done, setDone] = useState(false);

  const submit = async (event) => {
    event.preventDefault();

    const next = {};
    const strength = scorePassword(values.password);
    if (strength.missing.length > 0) {
      next.password = `Add ${strength.missing.join(", ")}.`;
    }
    if (values.confirm !== values.password) {
      next.confirm = "Passwords do not match.";
    }
    setErrors(next);
    if (Object.keys(next).length > 0) return;

    setSubmitting(true);
    setFormError(null);
    try {
      await api.resetPassword({
        token,
        password: values.password,
        confirm_password: values.confirm,
      });
      setDone(true);
    } catch (error) {
      setFormError(
        error.code === "TOKEN_EXPIRED"
          ? "This reset link expired. Request a new one."
          : error.message,
      );
    } finally {
      setSubmitting(false);
    }
  };

  if (!token) {
    return (
      <AuthLayout>
        <span className="grid size-11 place-items-center rounded-full bg-warn-soft">
          <KeyRound size={19} className="text-warn" strokeWidth={1.8} />
        </span>
        <AuthHeading
          eyebrow="Password reset"
          title="This link is incomplete."
          lead="The reset link is missing its token. Request a fresh link and use the newest email."
        />
        <Button to="/forgot-password" className="mt-6 w-full">
          Request a new link
          <ArrowRight size={15} aria-hidden="true" />
        </Button>
      </AuthLayout>
    );
  }

  if (done) {
    return (
      <AuthLayout
        footer={
          <>
            Need an account?{" "}
            <Link to="/signup" className="text-ink underline underline-offset-4">
              Create one
            </Link>
          </>
        }
      >
        <span className="grid size-11 place-items-center rounded-full bg-signal-soft">
          <KeyRound size={19} className="text-signal" strokeWidth={1.8} />
        </span>
        <AuthHeading
          eyebrow="Password updated"
          title="You can sign in now."
          lead="Every other session was signed out. Use the new password on all your devices."
        />
        <Button to="/signin" className="mt-6 w-full">
          Go to sign in
          <ArrowRight size={15} aria-hidden="true" />
        </Button>
      </AuthLayout>
    );
  }

  return (
    <AuthLayout
      footer={
        <>
          Link expired?{" "}
          <Link to="/forgot-password" className="text-ink underline underline-offset-4">
            Request another
          </Link>
        </>
      }
    >
      <AuthHeading
        eyebrow="Choose a new password"
        title="Make it a good one."
        lead="At least eight characters with a number. This link works once."
      />

      <form onSubmit={submit} className="mt-7" noValidate>
        {formError ? (
          <div className="mb-5">
            <Alert title="Could not reset the password">{formError}</Alert>
          </div>
        ) : null}

        <div className="space-y-4">
          <Field label="New password" htmlFor="password" error={errors.password}>
            <PasswordInput
              id="password"
              autoComplete="new-password"
              placeholder="New password"
              value={values.password}
              error={errors.password}
              onChange={(event) => {
                setValues((current) => ({ ...current, password: event.target.value }));
                setErrors((current) => ({ ...current, password: undefined }));
              }}
            />
            <PasswordStrength password={values.password} />
          </Field>

          <Field label="Confirm new password" htmlFor="confirm" error={errors.confirm}>
            <PasswordInput
              id="confirm"
              autoComplete="new-password"
              placeholder="Repeat the password"
              value={values.confirm}
              error={errors.confirm}
              onChange={(event) => {
                setValues((current) => ({ ...current, confirm: event.target.value }));
                setErrors((current) => ({ ...current, confirm: undefined }));
              }}
            />
          </Field>
        </div>

        <Button type="submit" className="mt-6 w-full" loading={submitting}>
          {submitting ? "Saving…" : "Set new password"}
          {submitting ? null : <ArrowRight size={15} aria-hidden="true" />}
        </Button>
      </form>
    </AuthLayout>
  );
}
