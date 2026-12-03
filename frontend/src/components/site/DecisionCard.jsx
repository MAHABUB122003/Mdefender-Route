import { ArrowRight } from "lucide-react";
import { Badge } from "../ui/Badge";

const layers = ["L0", "L1", "L2", "L3", "L4", "L5"];

const rows = [
  {
    domain: "youtube.com",
    note: "SafeSearch enforced",
    variant: "outline",
    label: "rewritten",
  },
  {
    domain: "school.gov.bd",
    note: "Trusted infrastructure",
    variant: "signal",
    label: "allowed",
  },
  {
    domain: "pixel.adnetwork.tld",
    note: "L2 signature match",
    variant: "danger",
    label: "blocked",
  },
];

export function DecisionCard({ className }) {
  return (
    <figure className={className}>
      <div className="overflow-hidden rounded-md border border-line bg-paper-raised/95">
        <div className="flex items-center justify-between border-b border-line px-4 py-2.5">
          <span className="font-mono text-[0.625rem] uppercase tracking-[0.14em] text-faint">
            DNS decision
          </span>
          <span className="u-tabular font-mono text-[0.625rem] text-faint">
            eval 4 ms
          </span>
        </div>

        <div className="px-4 py-4">
          <div className="flex items-start justify-between gap-3">
            <code className="break-all font-mono text-[0.8125rem] text-ink">
              cdn.1xbet-mirror.xyz
            </code>
            <Badge variant="danger" className="shrink-0">
              blocked
            </Badge>
          </div>
          <p className="mt-2 font-mono text-[0.6875rem] text-muted">
            L3 · betting mirror pattern · confidence 0.94
          </p>
          <p className="mt-1 font-mono text-[0.6875rem] text-faint">
            answer 0.0.0.0 · ttl 300
          </p>
        </div>

        <div className="space-y-2.5 border-t border-line px-4 py-3.5">
          {rows.map((row) => (
            <div key={row.domain} className="flex items-center justify-between gap-3">
              <code className="truncate font-mono text-[0.6875rem] text-ink-soft">
                {row.domain}
              </code>
              <Badge variant={row.variant}>{row.label}</Badge>
            </div>
          ))}
        </div>

        <div className="flex items-center justify-between gap-1 border-t border-line px-3 py-2.5">
          <div className="flex flex-wrap gap-1">
            {layers.map((layer) => (
              <span
                key={layer}
                className={
                  layer === "L3"
                    ? "rounded-xs border border-ink bg-ink px-1.5 py-0.5 font-mono text-[0.5625rem] text-paper"
                    : "rounded-xs border border-line px-1.5 py-0.5 font-mono text-[0.5625rem] text-faint"
                }
              >
                {layer}
              </span>
            ))}
          </div>
          <ArrowRight size={12} className="shrink-0 text-faint" aria-hidden="true" />
        </div>
      </div>
      <figcaption className="mt-3 font-mono text-[0.625rem] uppercase tracking-[0.12em] text-faint">
        Illustrative decision trace
      </figcaption>
    </figure>
  );
}
