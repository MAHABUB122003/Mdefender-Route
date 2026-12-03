import { Link } from "react-router-dom";
import { Logo } from "./Logo";
import { DotField } from "./DotField";

const columns = [
  {
    title: "Product",
    links: [
      { label: "Features", to: "/features" },
      { label: "How it works", to: "/how-it-works" },
      { label: "Router compatibility", to: "/how-it-works" },
      { label: "Pricing", to: "/pricing" },
    ],
  },
  {
    title: "Protection",
    links: [
      { label: "Filter categories", to: "/features" },
      { label: "AI security engine", to: "/features" },
      { label: "Family controls", to: "/features" },
      { label: "School & office", to: "/features" },
    ],
  },
  {
    title: "Company",
    links: [
      { label: "About", to: "/about" },
      { label: "Contact", to: "/contact" },
      { label: "Documentation", to: "/docs" },
      { label: "FAQ", to: "/faq" },
    ],
  },
  {
    title: "Legal",
    links: [
      { label: "Privacy policy", to: "/privacy" },
      { label: "Terms of service", to: "/terms" },
      { label: "Security policy", to: "/security" },
      { label: "Acceptable use", to: "/acceptable-use" },
    ],
  },
];

export function SiteFooter() {
  return (
    <footer className="relative overflow-hidden border-t border-line">
      <DotField className="pointer-events-none absolute -right-20 -bottom-24 h-[380px] w-[520px] opacity-40 fade-radial-soft" />

      <div className="u-container relative py-16">
        <div className="grid gap-12 lg:grid-cols-[1.1fr_2fr]">
          <div>
            <Logo />
            <p className="mt-4 max-w-[32ch] text-small text-muted">
              Network-wide DNS protection for homes, schools and offices. One
              router change, every device covered.
            </p>
            <p className="mt-6 font-mono text-[0.625rem] uppercase tracking-[0.14em] text-faint">
              Built for the open internet
            </p>
          </div>

          <div className="grid grid-cols-2 gap-x-8 gap-y-10 sm:grid-cols-4">
            {columns.map((column) => (
              <div key={column.title}>
                <h2 className="font-mono text-[0.625rem] uppercase tracking-[0.14em] text-faint">
                  {column.title}
                </h2>
                <ul className="mt-4 space-y-2.5">
                  {column.links.map((link) => (
                    <li key={link.label}>
                      <Link
                        to={link.to}
                        className="text-small text-ink-soft transition-colors hover:text-ink"
                      >
                        {link.label}
                      </Link>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </div>

        <div className="mt-14 flex flex-col gap-4 border-t border-line pt-6 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
            <p className="text-small text-muted">
              © {new Date().getFullYear()} MDefender Route.
            </p>
            <Link
              to="/cookies"
              className="text-[0.75rem] text-muted transition-colors hover:text-ink"
            >
              Cookies
            </Link>
            <Link
              to="/refund"
              className="text-[0.75rem] text-muted transition-colors hover:text-ink"
            >
              Refunds
            </Link>
            <Link
              to="/data-retention"
              className="text-[0.75rem] text-muted transition-colors hover:text-ink"
            >
              Retention
            </Link>
            <Link
              to="/status"
              className="text-[0.75rem] text-muted transition-colors hover:text-ink"
            >
              Status
            </Link>
          </div>
          <p className="max-w-[62ch] text-[0.75rem] leading-relaxed text-muted">
            MDefender Route filters domain lookups at the DNS layer. It does not
            inspect encrypted traffic, and it is not a substitute for device-level
            malware protection.
          </p>
        </div>
      </div>
    </footer>
  );
}
