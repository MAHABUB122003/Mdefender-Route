import { useState } from "react";
import { Link, Navigate, useNavigate } from "react-router-dom";
import { ArrowRight } from "lucide-react";
import { AuthHeading, AuthLayout } from "../../components/auth/AuthLayout";
import { Alert, Checkbox, Field, PasswordInput, TextInput } from "../../components/auth/Field";
import { AuthDivider, GoogleButton } from "../../components/auth/GoogleButton";
import { PasswordStrength } from "../../components/auth/PasswordStrength";
import { scorePassword } from "../../lib/password";
import { Button } from "../../components/ui/Button";
import { useAuth } from "../../lib/auth";

const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export function SignUp() {
  const navigate = useNavigate();
  const { status, register, google } = useAuth();
  const [justRegistered, setJustRegistered] = useState(false);

  const [values, setValues] = useState({
    name: "",
    email: "",
    password: "",
    confirmPassword: "",
    acceptTerms: false,
  });
  const [errors, setErrors] = useState({});
  const [formError, setFormError] = useState(null);
  const [googleNote, setGoogleNote] = useState(null);
  const [submitting, setSubmitting] = useState(false);

  if (status === "restoring") {
    return (
      <div className="flex min-h-screen items-center justify-center bg-paper">
        <span className="font-mono text-[0.625rem] uppercase tracking-[0.18em] text-faint">
          Checking session
        </span>
      </div>
    );
  }

  if (status === "authenticated" && !justRegistered) {
    return <Navigate to="/app" replace />;
  }

  const update = (field) => (event) => {
    const value = field === "acceptTerms" ? event.target.checked : event.target.value;
    setValues((current) => ({ ...current, [field]: value }));
    setErrors((current) => ({ ...current, [field]: undefined }));
    setFormError(null);
  };

  const validate = () => {
    const next = {};

    if (values.name.trim().length < 2) {
      next.name = "Enter your full name.";
    }
    if (!emailPattern.test(values.email.trim())) {
      next.email = "Enter a valid email address.";
    }
    const strength = scorePassword(values.password);
    if (strength.missing.length > 0) {
      next.password = `Add ${strength.missing.join(", ")}.`;
    }
    if (values.confirmPassword !== values.password) {
      next.confirmPassword = "Passwords do not match.";
    }
    if (!values.acceptTerms) {
      next.acceptTerms = "Accept the terms and privacy policy to continue.";
    }

    setErrors(next);
    return Object.keys(next).length === 0;
  };

  const submit = async (event) => {
    event.preventDefault();
    if (!validate()) return;

    setSubmitting(true);
    setFormError(null);
    setJustRegistered(true);
    try {
      const result = await register(values);
      navigate("/verify-pending", {
        state: {
          email: values.email.trim(),
          devVerificationUrl: result.devVerificationUrl,
        },
      });
    } catch (error) {
      setJustRegistered(false);
      if (error.code === "VALIDATION_ERROR" && Array.isArray(error.details)) {
        setErrors(
          Object.fromEntries(error.details.map((item) => [item.field, item.message])),
        );
      }
      if (error.code === "WEAK_PASSWORD" && error.details?.problems) {
        setErrors({ password: error.details.problems.join(" ") });
      }
      setFormError(
        error.code === "EMAIL_TAKEN"
          ? `${error.message}`
          : error.message,
      );
    } finally {
      setSubmitting(false);
    }
  };

  const handleGoogle = async (credential) => {
    setFormError(null);
    try {
      await google(credential);
      navigate("/app", { replace: true });
    } catch (error) {
      setFormError(error.message);
    }
  };

  return (
    <AuthLayout
      footer={
        <>
          Already have an account?{" "}
          <Link
            to="/signin"
            className="text-ink underline decoration-line-strong underline-offset-4 hover:decoration-ink"
          >
            Sign in
          </Link>
        </>
      }
    >
      <AuthHeading
        eyebrow="Create account"
        title="Protect the whole network."
        lead="One account, every device. Set up your first network in about five minutes."
      />

      <form onSubmit={submit} className="mt-7" noValidate>
        {formError ? (
          <div className="mb-5">
            <Alert
              title={
                formError.includes("already exists")
                  ? "That email is already registered"
                  : "Could not create your account"
              }
            >
              {formError}
              {formError.includes("already exists") ? (
                <>
                  {" "}
                  <Link to="/signin" className="underline underline-offset-2">
                    Sign in instead
                  </Link>
                  .
                </>
              ) : null}
            </Alert>
          </div>
        ) : null}

        <div className="space-y-4">
          <Field label="Full name" htmlFor="name" error={errors.name}>
            <TextInput
              id="name"
              name="name"
              autoComplete="name"
              placeholder="Rehana Ahmed"
              value={values.name}
              onChange={update("name")}
              error={errors.name}
            />
          </Field>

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
            hint="8+ characters"
          >
            <PasswordInput
              id="password"
              name="password"
              autoComplete="new-password"
              placeholder="Choose a password"
              value={values.password}
              onChange={update("password")}
              error={errors.password}
            />
            <PasswordStrength password={values.password} />
          </Field>

          <Field
            label="Confirm password"
            htmlFor="confirmPassword"
            error={errors.confirmPassword}
          >
            <PasswordInput
              id="confirmPassword"
              name="confirmPassword"
              autoComplete="new-password"
              placeholder="Repeat the password"
              value={values.confirmPassword}
              onChange={update("confirmPassword")}
              error={errors.confirmPassword}
            />
          </Field>
        </div>

        <div className="mt-5">
          <Checkbox
            id="terms"
            checked={values.acceptTerms}
            onChange={(value) =>
              setValues((current) => ({ ...current, acceptTerms: value }))
            }
            error={errors.acceptTerms}
          >
            I agree to the{" "}
            <Link to="/terms" className="text-ink underline underline-offset-2">
              terms of service
            </Link>{" "}
            and{" "}
            <Link to="/privacy" className="text-ink underline underline-offset-2">
              privacy policy
            </Link>
            .
          </Checkbox>
        </div>

        <Button type="submit" className="mt-6 w-full" loading={submitting}>
          {submitting ? "Creating account…" : "Create account"}
          {submitting ? null : <ArrowRight size={15} aria-hidden="true" />}
        </Button>
      </form>

      <div className="my-6">
        <AuthDivider />
      </div>

      <GoogleButton
        onCredential={handleGoogle}
        onUnavailable={setGoogleNote}
        label="Sign up with Google"
      />

      {googleNote ? (
        <div className="mt-3">
          <Alert tone="info">{googleNote}</Alert>
        </div>
      ) : null}
    </AuthLayout>
  );
}
