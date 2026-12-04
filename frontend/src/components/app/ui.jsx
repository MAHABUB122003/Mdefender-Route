import { useState } from "react";
import { Check, Copy } from "lucide-react";
import { cn } from "../../lib/cn";
import { Badge } from "../ui/Badge";

const STATUS = {
  connected: { label: "Connected", variant: "signal", dot: "bg-signal" },
  pending: { label: "Pending", variant: "warn", dot: "bg-warn" },
  not_connected: { label: "Not connected", variant: "neutral", dot: "bg-faint" },
  failed: { label: "Failed", variant: "danger", dot: "bg-danger" },
  paused: { label: "Paused", variant: "neutral", dot: "bg-muted" },
};

export function StatusPill({ status }) {
  const meta = STATUS[status] ?? STATUS.not_connected;
  return (
    <span
      className={cn(
        "inline-flex items-center gap-2 rounded-full border px-2.5 py-1 font-mono text-[0.5625rem] uppercase tracking-[0.1em]",
        meta.variant === "signal" && "border-signal/25 bg-signal-soft text-signal",
        meta.variant === "warn" && "border-warn/25 bg-warn-soft text-warn",
        meta.variant === "danger" && "border-danger/25 bg-danger-soft text-danger",
        meta.variant === "neutral" && "border-line bg-paper text-muted",
      )}
    >
      <span className={cn("size-1.5 rounded-full", meta.dot)} />
      {meta.label}
    </span>
  );
}

export function CopyField({ label, value, hint, mono = true }) {
  const [copied, setCopied] = useState(false);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="rounded-xs border border-line bg-paper-raised p-3.5">
      <div className="flex items-center justify-between gap-3">
        <span className="font-mono text-[0.5625rem] uppercase tracking-[0.12em] text-faint">
          {label}
        </span>
        <button
          type="button"
          onClick={copy}
          className="inline-flex items-center gap-1 text-[0.6875rem] text-muted transition-colors hover:text-ink"
          aria-label={`Copy ${label}`}
        >
          {copied ? (
            <>
              <Check size={12} className="text-signal" /> Copied
            </>
          ) : (
            <>
              <Copy size={12} /> Copy
            </>
          )}
        </button>
      </div>
      <p
        className={cn(
          "mt-2 whitespace-pre-wrap break-all text-[0.8125rem] text-ink",
          mono && "font-mono text-[0.75rem]",
        )}
      >
        {value}
      </p>
      {hint ? <p className="mt-1.5 text-[0.6875rem] leading-relaxed text-muted">{hint}</p> : null}
    </div>
  );
}

export function Panel({ title, action, children, className }) {
  return (
    <section className={cn("rounded-md border border-line bg-paper-raised", className)}>
      {(title || action) && (
        <header className="flex items-center justify-between gap-4 border-b border-line px-5 py-3.5">
          <h2 className="text-[0.875rem] font-medium text-ink">{title}</h2>
          {action}
        </header>
      )}
      <div className="p-5">{children}</div>
    </section>
  );
}

export function Metric({ label, value, hint, emphasis }) {
  return (
    <div className="border-t border-line pt-3">
      <p className="font-mono text-[0.5625rem] uppercase tracking-[0.12em] text-faint">
        {label}
      </p>
      <p
        className={cn(
          "u-tabular mt-2 tracking-[-0.02em] text-ink",
          emphasis ? "text-[1.75rem] font-medium" : "text-[1.375rem]",
        )}
      >
        {value}
      </p>
      {hint ? <p className="mt-1 text-[0.6875rem] text-muted">{hint}</p> : null}
    </div>
  );
}

export function SoonTag() {
  return <Badge variant="neutral">Soon</Badge>;
}
