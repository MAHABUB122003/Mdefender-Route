const stages = [
  {
    index: "01",
    title: "Every device",
    detail: "phones · laptops · TVs · consoles · IoT",
    lines: ["Nothing installed", "Nothing to configure"],
  },
  {
    index: "02",
    title: "Your router",
    detail: "DNS → 203.0.113.10 / .11",
    lines: ["One setting, four minutes", "Dedicated to your network"],
  },
  {
    index: "03",
    title: "MDefender resolver",
    detail: "5 layers · your policy",
    lines: ["Rules checked in order", "Decision in single-digit ms"],
  },
  {
    index: "04",
    title: "The internet",
    detail: "allowed lookups only",
    lines: ["Page loads at full speed", "Traffic never proxies"],
  },
];

export function ArchitectureDiagram() {
  return (
    <div className="overflow-hidden rounded-md border border-night-line">
      <ol className="grid divide-y divide-night-line md:grid-cols-4 md:divide-x md:divide-y-0">
        {stages.map((stage) => (
          <li key={stage.index} className="p-5 md:p-6">
            <div className="flex items-baseline justify-between gap-3">
              <span className="font-mono text-[0.625rem] tracking-[0.14em] text-paper/35">
                {stage.index}
              </span>
              <span className="size-1.5 rounded-full bg-paper/25" />
            </div>
            <h3 className="mt-5 text-[0.9375rem] font-medium text-paper">
              {stage.title}
            </h3>
            <p className="mt-1.5 font-mono text-[0.625rem] uppercase leading-relaxed tracking-[0.08em] text-paper/40">
              {stage.detail}
            </p>
            <ul className="mt-4 space-y-1.5">
              {stage.lines.map((line) => (
                <li key={line} className="text-[0.75rem] leading-snug text-paper/60">
                  {line}
                </li>
              ))}
            </ul>
          </li>
        ))}
      </ol>
    </div>
  );
}
