import { cn } from "../../lib/cn";

export function DotField({ className, tone = "light" }) {
  return (
    <div
      aria-hidden="true"
      className={cn(
        tone === "dark" ? "dot-field-dark" : "dot-field",
        className,
      )}
    />
  );
}
