import { useState } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router-dom";
import { ArrowRight } from "lucide-react";
import { AuthHeading, AuthLayout } from "../../components/auth/AuthLayout";
import { Alert, Checkbox, Field, PasswordInput, TextInput } from "../../components/auth/Field";
import { AuthDivider, GoogleButton } from "../../components/auth/GoogleButton";
import { Button } from "../../components/ui/Button";
import { useAuth } from "../../lib/auth";

const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export function SignIn() {
  const navigate = useNavigate();
  const location = useLocation();
  const { status, login, google } = useAuth();

  const [values, setValues] = useState({ email: "", password: "", remember: true });
  const [errors, setErrors] = useState({});
  const [formError, setFormError] = useState(null);
  const [googleNote, setGoogleNote] = useState(null);
  const [submitting, setSubmitting] = useState(false);

  const rawFrom = location.state?.from;
  const nextPath =
    typeof rawFrom === "string" && rawFrom.startsWith("/") && !rawFrom.startsWith("//")
      ? rawFrom
      : "/app";

  if (status === "restoring") {
    return (
      <div className="flex min-h-screen items-center justify-center bg-paper">
        <span className="font-mono text-[0.625rem] uppercase tracking-[0.18em] text-faint">
          Checking session
        </span>
      </div>
    );
  }

  if (status === "authenticated") {
    return <Navigate to={nextPath} replace />;
  }

  const update = (field) => (event) => {
    const value = field === "remember" ? event.target.checked : event.target.value;
    setValues((current) => ({ ...current, [field]: value }));
    setErrors((current) => ({ ...current, [field]: undefined }));
    setFormError(null);
  };

  const validate = () => {
    const next = {};
    if (!emailPattern.test(values.email.trim())) {
      next.email = "Enter the email address on your account.";
    }
    if (!values.password) {
      next.password = "Enter your password.";
    }
    setErrors(next);
    return Object.keys(next).length === 0;
  };

  const submit = async (event) => {
    event.preventDefault();
    if (!validate()) return;

    setSubmitting(true);
    setFormError(null);
    try {
      const result = await login(values.email.trim(), values.password, values.remember);
      if (result.mfaRequired) {
        navigate("/two-factor", { state: { tempToken: result.tempToken } });
      } else {
        navigate(nextPath, { replace: true });
      }
    } catch (error) {
      if (error.code === "VALIDATION_ERROR" && Array.isArray(error.details)) {
        setErrors(
          Object.fromEntries(error.details.map((item) => [item.field, item.message])),
        );
      }
      setFormError(error.message);
    } finally {
      setSubmitting(false);
    }
  };

  const handleGoogle = async (credential) => {
    setFormError(null);
    try {
      await google(credential);
      navigate(nextPath, { replace: true });
    } catch (error) {
      setFormError(error.message);
    }
  };

  return (
    <AuthLayout
      footer={
        <>
          New to MDefender Route?{" "}
          <Link
            to="/signup"
            className="text-ink underline decoration-line-strong underline-offset-4 hover:decoration-ink"
          >
            Create an account
          </Link>
        </>
      }
    >
      <AuthHeading
        eyebrow="Welcome back"
        title="Sign in to your network."
        lead="Protection status, rules and activity for every network you manage."
      />

      <form onSubmit={submit} className="mt-7" noValidate>
        {formError ? (
          <div className="mb-5">
            <Alert title="Could not sign you in">{formError}</Alert>
          </div>
        ) : null}

        <div className="space-y-4">
          <Field label="Email address" htmlFor="email" error={errors.email}>
            <TextInput
              id="email"
              name="email"
              type="email"
              autoComplete="email"
              placeholder="you@example.com"
              value={values.email}
              onChange={update("email")}
              error={errors.email}
            />
          </Field>

          <Field
            label="Password"
            htmlFor="password"
            error={errors.password}
            hint={
              <Link
                to="/forgot-password"
                className="text-muted underline decoration-line-strong underline-offset-2 hover:text-ink"
              >
                Forgot password?
              </Link>
            }
          >
            <PasswordInput
              id="password"
              name="password"
              autoComplete="current-password"
              placeholder="Your password"
              value={values.password}
              onChange={update("password")}
              error={errors.password}
            />
          </Field>
        </div>

        <div className="mt-4">
          <Checkbox
            id="remember"
            checked={values.remember}
            onChange={(value) =>
              setValues((current) => ({ ...current, remember: value }))
            }
          >
            Keep me signed in on this device
          </Checkbox>
        </div>

        <Button type="submit" className="mt-6 w-full" loading={submitting}>
          {submitting ? "Signing in…" : "Sign in"}
          {submitting ? null : <ArrowRight size={15} aria-hidden="true" />}
        </Button>
      </form>

      <div className="my-6">
        <AuthDivider />
      </div>

      <GoogleButton
        onCredential={handleGoogle}
        onUnavailable={setGoogleNote}
        label="Sign in with Google"
      />

      {googleNote ? (
        <div className="mt-3">
          <Alert tone="info">{googleNote}</Alert>
        </div>
      ) : null}

      <p className="mt-6 text-[0.6875rem] leading-relaxed text-faint">
        By signing in you agree to the{" "}
        <Link to="/terms" className="text-muted underline underline-offset-2 hover:text-ink">
          terms of service
        </Link>{" "}
        and{" "}
        <Link to="/privacy" className="text-muted underline underline-offset-2 hover:text-ink">
          privacy policy
        </Link>
        .
      </p>
    </AuthLayout>
  );
}
