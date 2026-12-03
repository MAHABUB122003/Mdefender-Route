import { useEffect, useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { ArrowRight, MailCheck, TriangleAlert } from "lucide-react";
import { AuthHeading, AuthLayout } from "../../components/auth/AuthLayout";
import { Button } from "../../components/ui/Button";
import { Spinner } from "../../components/auth/Field";
import { useAuth } from "../../lib/auth";

const inFlightVerification = new Map();

export function VerifyEmail() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const { verifyEmail, status } = useAuth();
  const token = params.get("token") ?? "";

  const [state, setState] = useState(token ? "checking" : "missing");
  const [message, setMessage] = useState("");
  const started = useRef(false);

  useEffect(() => {
    if (!token || started.current) return;
    started.current = true;
    let active = true;

    let promise = inFlightVerification.get(token);
    if (!promise) {
      promise = verifyEmail(token);
      inFlightVerification.set(token, promise);
    }

    promise
      .then(() => {
        if (active) setState("success");
      })
      .catch((error) => {
        if (active) {
          setMessage(error.message);
          setState("error");
        }
      });

    return () => {
      active = false;
    };
  }, [token, verifyEmail]);

  if (state === "checking") {
    return (
      <AuthLayout>
        <div className="flex items-center gap-3 text-muted">
          <Spinner />
          <p className="text-[0.875rem]">Verifying your email…</p>
        </div>
        <AuthHeading
          eyebrow="Email verification"
          title="One moment."
          lead="We are checking the link and marking your account as verified."
        />
      </AuthLayout>
    );
  }

  if (state === "success") {
    return (
      <AuthLayout
        footer={
          status === "authenticated" ? null : (
            <>
              Ready?{" "}
              <Link to="/signin" className="text-ink underline underline-offset-4">
                Sign in
              </Link>
            </>
          )
        }
      >
        <span className="grid size-11 place-items-center rounded-full bg-signal-soft">
          <MailCheck size={19} className="text-signal" strokeWidth={1.8} />
        </span>
        <AuthHeading
          eyebrow="Verified"
          title="Email confirmed."
          lead="Your account is fully active. Add a network and point your router at the addresses we assign."
        />
        <Button
          className="mt-6 w-full"
          onClick={() =>
            navigate(status === "authenticated" ? "/app" : "/signin", { replace: true })
          }
        >
          {status === "authenticated" ? "Continue to your account" : "Sign in"}
          <ArrowRight size={15} aria-hidden="true" />
        </Button>
      </AuthLayout>
    );
  }

  return (
    <AuthLayout>
      <span className="grid size-11 place-items-center rounded-full bg-warn-soft">
        <TriangleAlert size={19} className="text-warn" strokeWidth={1.8} />
      </span>
      <AuthHeading
        eyebrow="Email verification"
        title={state === "missing" ? "This link has no token." : "This link did not work."}
        lead={
          state === "missing"
            ? "Open the verification link from the email exactly as it was sent."
            : message || "The link may have expired or already been used."
        }
      />
      <div className="mt-6 flex flex-col gap-3">
        <Button to="/verify-pending" variant="secondary" className="w-full">
          Send a new verification email
        </Button>
        <Button to="/signin" variant="ghost" className="w-full">
          Back to sign in
        </Button>
      </div>
    </AuthLayout>
  );
}
