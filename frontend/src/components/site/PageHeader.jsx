import { SectionLabel } from "../ui/SectionLabel";

export function PageHeader({ label, title, lead, meta, children }) {
  return (
    <header className="relative overflow-hidden border-b border-line">
      <div className="u-container py-16 lg:py-24">
        <SectionLabel>{label}</SectionLabel>
        <h1 className="mt-6 max-w-[24ch] text-display-l">{title}</h1>
        {lead ? (
          <p className="mt-6 max-w-[62ch] text-body-lg text-ink-soft">{lead}</p>
        ) : null}
        {meta?.length ? (
          <div className="mt-8 flex flex-wrap gap-x-8 gap-y-2">
            {meta.map((item) => (
              <span
                key={item}
                className="font-mono text-[0.625rem] uppercase tracking-[0.14em] text-faint"
              >
                {item}
              </span>
            ))}
          </div>
        ) : null}
        {children}
      </div>
    </header>
  );
}
