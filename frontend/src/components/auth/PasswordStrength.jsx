import { useMemo } from "react";
import { cn } from "../../lib/cn";
import { scorePassword } from "../../lib/password";

export function PasswordStrength({ password }) {
  const { score, label, missing } = useMemo(() => scorePassword(password), [password]);

  if (!password) return null;

  const colour =
    score <= 1 ? "bg-danger" : score === 2 ? "bg-warn" : score === 3 ? "bg-signal/70" : "bg-signal";

  return (
    <div className="mt-2" aria-live="polite">
      <div className="flex gap-1">
        {[0, 1, 2, 3].map((index) => (
          <span
            key={index}
            className={cn(
              "h-[3px] flex-1 rounded-full transition-colors",
              index < score ? colour : "bg-line",
            )}
          />
        ))}
      </div>
      <p className="mt-1.5 flex flex-wrap items-baseline justify-between gap-2 text-[0.6875rem]">
        <span className={score <= 1 ? "text-danger" : "text-muted"}>{label}</span>
        {missing.length ? (
          <span className="text-faint">Add {missing.join(", ")}</span>
        ) : (
          <span className="text-faint">Good to go</span>
        )}
      </p>
    </div>
  );
}
