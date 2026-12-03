import { Link } from "react-router-dom";
import { ArrowLeft } from "lucide-react";
import { Logo } from "../site/Logo";
import { DotField } from "../site/DotField";

const points = [
  ["01", "One DNS change covers every device on the network."],
  ["02", "Filtering decisions reach the resolver in under two seconds."],
  ["03", "Seven days of logs by default. Lower it whenever you want."],
];

export function AuthLayout({ children, footer }) {
  return (
    <div className="grid min-h-screen lg:grid-cols-[0.92fr_1.08fr]">
      {/* brand panel */}
      <aside className="relative hidden overflow-hidden bg-night px-10 py-10 text-paper lg:flex lg:flex-col xl:px-14">
        <DotField
          tone="dark"
          className="pointer-events-none absolute -right-24 top-1/3 h-[520px] w-[620px] opacity-50 fade-radial"
        />

        <div className="relative">
          <Link to="/" aria-label="MDefender Route — home">
            <Logo tone="dark" />
          </Link>
        </div>

        <div className="relative my-auto py-10">
          <div className="max-w-[24ch]">
            <p className="font-mono text-[0.625rem] uppercase tracking-[0.16em] text-paper/40">
              Network protection
            </p>
            <h2 className="mt-5 text-display-m text-paper">
              Every device.
              <br />
              One{" "}
              <em className="font-serif font-normal italic tracking-[-0.01em]">setting</em>.
            </h2>
          </div>

          <ul className="mt-10 space-y-4 border-t border-night-line pt-6">
            {points.map(([index, text]) => (
              <li key={index} className="flex gap-4">
                <span className="font-mono text-[0.5625rem] text-paper/35">{index}</span>
                <span className="max-w-[34ch] text-[0.8125rem] leading-relaxed text-paper/55">
                  {text}
                </span>
              </li>
            ))}
          </ul>
        </div>

        <p className="relative border-t border-night-line pt-5 font-mono text-[0.5625rem] uppercase tracking-[0.14em] text-paper/35">
          DNS-layer filtering · not a substitute for endpoint protection
        </p>
      </aside>

      {/* form panel */}
      <div className="relative flex flex-col">
        <div className="flex items-center justify-between border-b border-line px-5 py-4 lg:border-0 lg:px-10 lg:py-6">
          <Link to="/" className="lg:hidden" aria-label="MDefender Route — home">
            <Logo />
          </Link>
          <span className="hidden lg:block" />
          <Link
            to="/"
            className="inline-flex items-center gap-2 text-[0.75rem] text-muted transition-colors hover:text-ink"
          >
            <ArrowLeft size={13} aria-hidden="true" />
            Back to site
          </Link>
        </div>

        <div className="flex flex-1 items-start justify-center px-5 py-8 sm:px-8 lg:items-center lg:py-16">
          <div className="w-full max-w-[420px]">{children}</div>
        </div>

        {footer ? (
          <div className="border-t border-line px-5 py-5 text-center lg:px-10">
            <p className="text-[0.75rem] text-muted">{footer}</p>
          </div>
        ) : null}
      </div>
    </div>
  );
}

export function AuthHeading({ eyebrow, title, lead }) {
  return (
    <>
      {eyebrow ? (
        <p className="font-mono text-[0.625rem] uppercase tracking-[0.16em] text-faint">
          {eyebrow}
        </p>
      ) : null}
      <h1 className="mt-3 text-[1.75rem] font-medium leading-[1.15] tracking-[-0.03em] text-ink">
        {title}
      </h1>
      {lead ? <p className="mt-2.5 text-[0.875rem] leading-relaxed text-muted">{lead}</p> : null}
    </>
  );
}
