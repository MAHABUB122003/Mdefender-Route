import { useEffect, useState } from "react";
import { Link, NavLink } from "react-router-dom";
import { LayoutDashboard, LogOut, Menu, X } from "lucide-react";
import { Logo } from "./Logo";
import { Button } from "../ui/Button";
import { cn } from "../../lib/cn";
import { useAuth } from "../../lib/auth";

const navigation = [
  { label: "Features", to: "/features" },
  { label: "How it works", to: "/how-it-works" },
  { label: "Pricing", to: "/pricing" },
  { label: "Docs", to: "/docs" },
  { label: "FAQ", to: "/faq" },
];

export function SiteHeader() {
  const { user, status, logout } = useAuth();
  const [scrolled, setScrolled] = useState(false);
  const [open, setOpen] = useState(false);
  const [signingOut, setSigningOut] = useState(false);

  const signedIn = status === "authenticated" || (status === "restoring" && Boolean(user));

  const handleLogout = async () => {
    setSigningOut(true);
    try {
      await logout();
      setOpen(false);
    } finally {
      setSigningOut(false);
    }
  };

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 6);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  useEffect(() => {
    if (!open) return undefined;
    const onKey = (event) => {
      if (event.key === "Escape") setOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open]);

  return (
    <header
      className={cn(
        "sticky top-0 z-50 border-b transition-colors duration-300",
        scrolled || open
          ? "border-line bg-paper/88 backdrop-blur-md"
          : "border-transparent bg-paper",
      )}
    >
      <div className="u-container flex h-[68px] items-center justify-between gap-6">
        <Link to="/" className="shrink-0" aria-label="MDefender Route — home">
          <Logo />
        </Link>

        <nav aria-label="Primary" className="hidden items-center gap-7 lg:flex">
          {navigation.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              className={({ isActive }) =>
                cn(
                  "text-small transition-colors hover:text-ink",
                  isActive ? "text-ink" : "text-ink-soft",
                )
              }
            >
              {item.label}
            </NavLink>
          ))}
        </nav>

        <div className="hidden items-center gap-4 sm:flex">
          {signedIn ? (
            <>
              <button
                type="button"
                onClick={handleLogout}
                disabled={signingOut}
                className="inline-flex items-center gap-1.5 text-small text-ink-soft transition-colors hover:text-ink disabled:opacity-50"
              >
                <LogOut size={14} aria-hidden="true" />
                {signingOut ? "Signing out…" : "Sign out"}
              </button>
              <Button to="/app" size="sm">
                <LayoutDashboard size={14} aria-hidden="true" />
                Dashboard
              </Button>
            </>
          ) : (
            <>
              <Link
                to="/signin"
                className="text-small text-ink-soft transition-colors hover:text-ink"
              >
                Sign in
              </Link>
              <Button to="/signup" size="sm">
                Start free
              </Button>
            </>
          )}
        </div>

        <button
          type="button"
          onClick={() => setOpen((value) => !value)}
          aria-expanded={open}
          aria-controls="mobile-nav"
          aria-label={open ? "Close menu" : "Open menu"}
          className="grid size-10 place-items-center rounded-full border border-line-strong text-ink lg:hidden"
        >
          {open ? <X size={16} /> : <Menu size={16} />}
        </button>
      </div>

      {open ? (
        <div id="mobile-nav" className="border-t border-line bg-paper lg:hidden">
          <nav aria-label="Mobile" className="u-container flex flex-col py-3">
            {navigation.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                onClick={() => setOpen(false)}
                className="border-b border-line/70 py-3.5 text-[0.9375rem] text-ink last:border-b-0"
              >
                {item.label}
              </NavLink>
            ))}
            <div className="mt-4 flex items-center gap-3 pb-2">
              {signedIn ? (
                <>
                  <Button
                    to="/app"
                    size="md"
                    className="flex-1"
                    onClick={() => setOpen(false)}
                  >
                    <LayoutDashboard size={14} aria-hidden="true" />
                    Dashboard
                  </Button>
                  <Button
                    type="button"
                    variant="secondary"
                    size="md"
                    className="flex-1"
                    loading={signingOut}
                    onClick={handleLogout}
                  >
                    <LogOut size={14} aria-hidden="true" />
                    Sign out
                  </Button>
                </>
              ) : (
                <>
                  <Button
                    to="/signin"
                    variant="secondary"
                    size="md"
                    className="flex-1"
                    onClick={() => setOpen(false)}
                  >
                    Sign in
                  </Button>
                  <Button
                    to="/signup"
                    size="md"
                    className="flex-1"
                    onClick={() => setOpen(false)}
                  >
                    Start free
                  </Button>
                </>
              )}
            </div>
          </nav>
        </div>
      ) : null}
    </header>
  );
}
