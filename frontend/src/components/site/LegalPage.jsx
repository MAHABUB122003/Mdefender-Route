import { PageHeader } from "./PageHeader";
import { SectionLabel } from "../ui/SectionLabel";
import { legalDocs } from "../../content/legal";

const order = [
  ["privacy", "/privacy"],
  ["terms", "/terms"],
  ["security", "/security"],
  ["acceptable-use", "/acceptable-use"],
  ["data-retention", "/data-retention"],
  ["cookies", "/cookies"],
  ["refund", "/refund"],
  ["responsible-disclosure", "/responsible-disclosure"],
];

export function LegalPage({ slug }) {
  const doc = legalDocs[slug];

  if (!doc) return null;

  return (
    <>
      <PageHeader
        label="Legal"
        title={doc.title}
        lead={doc.summary}
        meta={[`Last updated ${doc.updated}`, "Applies to all plans"]}
      />

      <div className="u-container py-14 lg:py-20">
        <div className="grid gap-12 lg:grid-cols-[240px_1fr] lg:gap-16">
          <aside className="lg:sticky lg:top-24 lg:self-start">
            <h2 className="font-mono text-[0.625rem] uppercase tracking-[0.14em] text-faint">
              On this page
            </h2>
            <nav aria-label="Sections" className="mt-4">
              <ol className="space-y-2.5 border-l border-line">
                {doc.sections.map((section) => (
                  <li key={section.id}>
                    <a
                      href={`#${section.id}`}
                      className="block border-l border-transparent pl-4 text-[0.8125rem] leading-snug text-muted transition-colors hover:border-ink hover:text-ink"
                    >
                      {section.heading}
                    </a>
                  </li>
                ))}
              </ol>
            </nav>
          </aside>

          <article className="max-w-[72ch]">
            {doc.sections.map((section) => (
              <section
                key={section.id}
                id={section.id}
                className="scroll-mt-28 border-t border-line py-8 first:border-t-0 first:pt-0"
              >
                <h2 className="text-[1.125rem] font-medium tracking-[-0.015em] text-ink">
                  {section.heading}
                </h2>

                {section.body?.map((paragraph) => (
                  <p
                    key={paragraph.slice(0, 40)}
                    className="mt-3 text-[0.875rem] leading-relaxed text-muted"
                  >
                    {paragraph}
                  </p>
                ))}

                {section.list ? (
                  <ul className="mt-4 space-y-2">
                    {section.list.map((item) => (
                      <li
                        key={item}
                        className="flex gap-3 text-[0.875rem] leading-relaxed text-muted"
                      >
                        <span
                          aria-hidden="true"
                          className="mt-[0.55rem] size-1 shrink-0 rounded-full bg-line-strong"
                        />
                        <span>{item}</span>
                      </li>
                    ))}
                  </ul>
                ) : null}

                {section.table ? (
                  <div className="mt-5 overflow-x-auto">
                    <table className="w-full min-w-[520px] border-collapse text-left">
                      <thead>
                        <tr className="border-y border-line">
                          {section.table.head.map((cell) => (
                            <th
                              key={cell}
                              className="py-2.5 pr-4 font-mono text-[0.5625rem] font-normal uppercase tracking-[0.12em] text-faint"
                            >
                              {cell}
                            </th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {section.table.rows.map((row) => (
                          <tr key={row[0]} className="border-b border-line">
                            {row.map((cell, index) => (
                              <td
                                key={cell}
                                className={
                                  index === 0
                                    ? "py-3 pr-4 text-[0.8125rem] text-ink"
                                    : "py-3 pr-4 text-[0.8125rem] text-muted"
                                }
                              >
                                {cell}
                              </td>
                            ))}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : null}
              </section>
            ))}
          </article>
        </div>
      </div>

      <section className="border-t border-line">
        <div className="u-container py-14">
          <SectionLabel>All policies</SectionLabel>
          <div className="mt-6 grid gap-x-10 gap-y-0 sm:grid-cols-2 lg:grid-cols-4">
            {order.map(([key, href]) => (
              <a
                key={key}
                href={href}
                aria-current={key === slug ? "page" : undefined}
                className={
                  key === slug
                    ? "border-t border-ink py-3 text-[0.8125rem] text-ink"
                    : "border-t border-line py-3 text-[0.8125rem] text-muted transition-colors hover:text-ink"
                }
              >
                {legalDocs[key].title}
              </a>
            ))}
          </div>
        </div>
      </section>
    </>
  );
}
