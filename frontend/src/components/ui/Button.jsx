import { Link } from "react-router-dom";
import { cn } from "../../lib/cn";

const base =
  "inline-flex items-center justify-center gap-2 rounded-full font-medium tracking-[-0.01em] transition-colors duration-200 ease-[cubic-bezier(.2,.7,.2,1)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ink disabled:pointer-events-none disabled:opacity-50";

const variants = {
  primary: "bg-ink text-paper hover:bg-ink/88",
  secondary:
    "border border-line-strong text-ink hover:border-ink hover:bg-ink/[0.03]",
  ghost: "text-ink hover:bg-ink/[0.05]",
  link: "rounded-none px-0 text-ink underline decoration-line-strong decoration-1 underline-offset-[5px] hover:decoration-ink",
  danger: "bg-danger text-paper hover:bg-danger/90",
  onDark: "bg-paper text-ink hover:bg-paper/90",
  onDarkOutline:
    "border border-night-line text-paper hover:border-paper/40 hover:bg-paper/[0.06]",
};

const sizes = {
  sm: "h-9 px-4 text-[0.8125rem]",
  md: "h-11 px-5 text-[0.875rem]",
  lg: "h-12 px-6 text-[0.9375rem]",
};

function Spinner() {
  return (
    <span
      aria-hidden="true"
      className="inline-block size-3.5 animate-spin rounded-full border-[1.5px] border-current border-t-transparent"
    />
  );
}

export function Button({
  variant = "primary",
  size = "md",
  href,
  to,
  loading = false,
  className,
  children,
  disabled,
  ...props
}) {
  const classes = cn(
    base,
    variants[variant] ?? variants.primary,
    sizes[size] ?? sizes.md,
    className,
  );

  if (to) {
    return (
      <Link to={to} className={classes} {...props}>
        {children}
      </Link>
    );
  }

  if (href) {
    return (
      <a href={href} className={classes} {...props}>
        {children}
      </a>
    );
  }

  return (
    <button className={classes} disabled={disabled || loading} {...props}>
      {loading ? <Spinner /> : null}
      {children}
    </button>
  );
}
