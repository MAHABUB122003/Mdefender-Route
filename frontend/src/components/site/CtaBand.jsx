import { ArrowRight } from "lucide-react";
import { Button } from "../ui/Button";
import { DotField } from "./DotField";
import { useAuth } from "../../lib/auth";

export function CtaBand({
  title = (
    <>
      Protect the network. Not forty-seven{" "}
      <em className="font-serif font-normal italic tracking-[-0.01em]">devices</em>.
    </>
  ),
  body = "Set up in five minutes. Cancel any time. No card for the free plan.",
  primary = { label: "Start free", href: "/signup" },
  secondary = { label: "Talk to sales", href: "/contact" },
}) {
  const { user, status } = useAuth();
  const signedIn = status === "authenticated" || (status === "restoring" && Boolean(user));
  const resolvedPrimary =
    signedIn && primary?.href === "/signup"
      ? { label: "Go to dashboard", href: "/app" }
      : primary;

  return (
    <section className="border-t border-line">
      <div className="u-container relative overflow-hidden py-20 lg:py-28">
        <DotField className="pointer-events-none absolute -right-24 -top-32 h-[420px] w-[560px] opacity-40 fade-radial-soft" />
        <div className="relative max-w-[640px]">
          <h2 className="text-display-l">{title}</h2>
        </div>
        <div className="relative mt-8 flex flex-wrap items-center gap-3">
          <Button to={resolvedPrimary.href} size="lg">
            {resolvedPrimary.label}
            <ArrowRight size={16} aria-hidden="true" />
          </Button>
          {secondary ? (
            <Button to={secondary.href} variant="secondary" size="lg">
              {secondary.label}
            </Button>
          ) : null}
        </div>
        {body ? (
          <p className="relative mt-6 text-small text-muted">{body}</p>
        ) : null}
      </div>
    </section>
  );
}
