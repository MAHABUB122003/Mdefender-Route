import { cn } from "../../lib/cn";

const variants = {
  neutral: "border-line bg-transparent text-muted",
  outline: "border-line-strong bg-transparent text-ink",
  signal: "border-signal/25 bg-signal-soft text-signal",
  danger: "border-danger/25 bg-danger-soft text-danger",
  warn: "border-warn/25 bg-warn-soft text-warn",
  solid: "border-ink bg-ink text-paper",
  onDark: "border-night-line bg-paper/[0.04] text-paper/75",
};

export function Badge({ variant = "neutral", className, children }) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-mono text-[0.625rem] uppercase leading-none tracking-[0.1em]",
        variants[variant] ?? variants.neutral,
        className,
      )}
    >
      {children}
    </span>
  );
}

export function Dot({ className }) {
  return (
    <span
      aria-hidden="true"
      className={cn("inline-block size-[5px] rounded-full bg-current", className)}
    />
  );
}
