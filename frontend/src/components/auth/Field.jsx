import { forwardRef, useId, useState } from "react";
import { Check, Eye, EyeOff } from "lucide-react";
import { cn } from "../../lib/cn";

const fieldBase =
  "w-full rounded-xs border bg-paper-raised px-3 py-2.5 text-[0.875rem] text-ink transition-colors placeholder:text-faint focus:outline-none focus-visible:outline-2 focus-visible:outline-offset-2 disabled:opacity-50";

export function Field({ label, htmlFor, error, hint, children, className }) {
  return (
    <div className={className}>
      <div className="flex items-baseline justify-between gap-3">
        <label htmlFor={htmlFor} className="text-[0.75rem] font-medium text-ink">
          {label}
        </label>
        {hint ? <span className="text-[0.6875rem] text-faint">{hint}</span> : null}
      </div>
      <div className="mt-1.5">{children}</div>
      {error ? (
        <p className="mt-1.5 text-[0.75rem] leading-snug text-danger" role="alert">
          {error}
        </p>
      ) : null}
    </div>
  );
}

export const TextInput = forwardRef(function TextInput(
  { error, className, ...props },
  ref,
) {
  return (
    <input
      ref={ref}
      aria-invalid={Boolean(error)}
      className={cn(fieldBase, error ? "border-danger" : "border-line-strong focus:border-ink", className)}
      {...props}
    />
  );
});

export function PasswordInput({ error, className, ...props }) {
  const [visible, setVisible] = useState(false);
  const id = useId();

  return (
    <div className="relative">
      <input
        id={id}
        type={visible ? "text" : "password"}
        aria-invalid={Boolean(error)}
        className={cn(
          fieldBase,
          "pr-11",
          error ? "border-danger" : "border-line-strong focus:border-ink",
          className,
        )}
        {...props}
      />
      <button
        type="button"
        onClick={() => setVisible((value) => !value)}
        aria-label={visible ? "Hide password" : "Show password"}
        aria-pressed={visible}
        className="absolute inset-y-0 right-0 grid w-11 place-items-center text-faint transition-colors hover:text-ink"
      >
        {visible ? <EyeOff size={15} /> : <Eye size={15} />}
      </button>
    </div>
  );
}

export function Checkbox({ checked, onChange, children, id, error }) {
  return (
    <div>
      <label htmlFor={id} className="flex cursor-pointer items-start gap-2.5">
        <span className="relative mt-0.5 size-[16px] shrink-0">
          <input
            id={id}
            type="checkbox"
            checked={checked}
            onChange={(event) => onChange(event.target.checked)}
            className="peer absolute inset-0 z-10 m-0 size-full cursor-pointer opacity-0"
          />
          <span
            className={cn(
              "grid size-full place-items-center rounded-[3px] border transition-colors peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2",
              checked ? "border-ink bg-ink" : "border-line-strong bg-paper-raised",
            )}
          >
            {checked ? <Check size={11} strokeWidth={2.6} className="text-paper" /> : null}
          </span>
        </span>
        <span className="text-[0.8125rem] leading-snug text-ink-soft">{children}</span>
      </label>
      {error ? (
        <p className="mt-1.5 text-[0.75rem] text-danger" role="alert">
          {error}
        </p>
      ) : null}
    </div>
  );
}

export function Alert({ tone = "danger", title, children }) {
  const tones = {
    danger: "border-danger/30 bg-danger-soft text-danger",
    warn: "border-warn/30 bg-warn-soft text-warn",
    info: "border-line-strong bg-paper-raised text-ink-soft",
    success: "border-signal/25 bg-signal-soft text-signal",
  };

  return (
    <div
      role={tone === "danger" ? "alert" : "status"}
      className={cn("rounded-xs border px-3.5 py-3 text-[0.8125rem] leading-relaxed", tones[tone])}
    >
      {title ? <p className="font-medium">{title}</p> : null}
      <div className={title ? "mt-1" : ""}>{children}</div>
    </div>
  );
}

export function Spinner() {
  return (
    <span
      aria-hidden="true"
      className="inline-block size-3.5 animate-spin rounded-full border-[1.5px] border-current border-t-transparent"
    />
  );
}
