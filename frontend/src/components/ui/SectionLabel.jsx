import { cn } from "../../lib/cn";

export function SectionLabel({ index, children, tone = "light", className }) {
  const isDark = tone === "dark";

  return (
    <div
      className={cn(
        "flex items-center gap-3 font-mono text-[0.625rem] uppercase tracking-[0.16em]",
        isDark ? "text-paper/45" : "text-muted",
        className,
      )}
    >
      {index ? <span aria-hidden="true">{index}</span> : null}
      <span
        aria-hidden="true"
        className={cn("h-px w-7", isDark ? "bg-paper/25" : "bg-line-strong")}
      />
      <span>{children}</span>
    </div>
  );
}
