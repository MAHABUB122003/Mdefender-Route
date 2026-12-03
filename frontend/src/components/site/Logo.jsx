import { cn } from "../../lib/cn";

export function LogoMark({ className }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className={cn("size-6", className)}
    >
      <path
        d="M12 2.35 20.2 5.9v6.05c0 4.32-3.18 7.7-8.2 9.7-5.02-2-8.2-5.38-8.2-9.7V5.9L12 2.35Z"
        stroke="currentColor"
        strokeWidth="1.2"
        strokeLinejoin="round"
      />
      <path
        d="M12 9.1v2.4M8.9 14.9l1.7-1.6M15.1 14.9l-1.7-1.6"
        stroke="currentColor"
        strokeWidth="1"
        strokeLinecap="round"
      />
      <circle cx="12" cy="8.15" r="1.35" fill="currentColor" />
      <circle cx="8.2" cy="15.7" r="1.15" fill="currentColor" />
      <circle cx="15.8" cy="15.7" r="1.15" fill="currentColor" />
    </svg>
  );
}

export function Logo({ tone = "light", className, showWordmark = true }) {
  const isDark = tone === "dark";

  return (
    <span
      className={cn(
        "inline-flex items-center gap-2.5",
        isDark ? "text-paper" : "text-ink",
        className,
      )}
    >
      <LogoMark />
      {showWordmark ? (
        <span className="text-[0.9688rem] font-semibold leading-none tracking-[-0.02em]">
          MDefender
          <span
            className={cn(
              "ml-1 font-normal",
              isDark ? "text-paper/55" : "text-muted",
            )}
          >
            Route
          </span>
        </span>
      ) : null}
    </span>
  );
}
