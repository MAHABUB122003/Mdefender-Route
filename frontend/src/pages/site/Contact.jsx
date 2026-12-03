import { useState } from "react";
import { ArrowRight, Check } from "lucide-react";
import { PageHeader } from "../../components/site/PageHeader";
import { SectionLabel } from "../../components/ui/SectionLabel";
import { Button } from "../../components/ui/Button";
import { cn } from "../../lib/cn";

const topics = [
  { value: "sales", label: "Plans and pricing" },
  { value: "support", label: "Setup and support" },
  { value: "security", label: "Security disclosure" },
  { value: "partnership", label: "ISP and partnership" },
  { value: "privacy", label: "Privacy and data requests" },
  { value: "press", label: "Press" },
];

const channels = [
  ["Support", "support@mdefenderroute.com", "Replies within 2 business days"],
  ["Sales", "sales@mdefenderroute.com", "Replies within 1 business day"],
  ["Security", "security@mdefenderroute.com", "Acknowledged within 2 business days"],
];

const initial = { name: "", email: "", topic: "sales", message: "" };

export function Contact() {
  const [values, setValues] = useState(initial);
  const [errors, setErrors] = useState({});
  const [status, setStatus] = useState("idle");

  const update = (field) => (event) => {
    setValues((current) => ({ ...current, [field]: event.target.value }));
    setErrors((current) => ({ ...current, [field]: undefined }));
  };

  const submit = (event) => {
    event.preventDefault();
    const next = {};

    if (values.name.trim().length < 2) {
      next.name = "Enter your name so we know who we are replying to.";
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(values.email.trim())) {
      next.email = "Enter a valid email address, for example name@example.com.";
    }
    if (values.message.trim().length < 20) {
      next.message = "Please add at least a sentence or two so we can help.";
    }

    setErrors(next);
    if (Object.keys(next).length > 0) return;

    setStatus("sending");
    window.setTimeout(() => setStatus("sent"), 700);
  };

  const fieldClass = (field) =>
    cn(
      "mt-2 w-full rounded-xs border bg-paper-raised px-3 py-2.5 text-[0.875rem] text-ink outline-none transition-colors placeholder:text-faint",
      errors[field]
        ? "border-danger focus:border-danger"
        : "border-line-strong focus:border-ink",
    );

  return (
    <>
      <PageHeader
        label="Contact"
        title={
          <>
            Talk to a{" "}
            <em className="font-serif font-normal italic tracking-[-0.01em]">
              human
            </em>
            .
          </>
        }
        lead="Questions about a router, a plan, a block that should not be there, or a vulnerability. Pick the right inbox and you will reach the person who can answer."
        meta={["Dhaka, Bangladesh", "Replies in 1–2 business days"]}
      />

      <section>
        <div className="u-container py-14 lg:py-20">
          <div className="grid gap-12 lg:grid-cols-[1.05fr_0.95fr] lg:gap-16">
            <div className="max-w-[560px]">
              {status === "sent" ? (
                <div
                  role="status"
                  className="rounded-md border border-line bg-paper-raised p-8"
                >
                  <span className="grid size-10 place-items-center rounded-full bg-signal-soft">
                    <Check size={18} strokeWidth={2} className="text-signal" />
                  </span>
                  <h2 className="mt-6 text-display-m">Message received.</h2>
                  <p className="mt-3 text-body text-muted">
                    Thanks, {values.name.split(" ")[0] || "there"}. We reply to{" "}
                    <span className="font-mono text-[0.8125rem] text-ink">
                      {values.email}
                    </span>{" "}
                    within one to two business days. Security reports are
                    acknowledged faster.
                  </p>
                  <div className="mt-6 flex flex-wrap gap-3">
                    <Button
                      variant="secondary"
                      onClick={() => {
                        setValues(initial);
                        setStatus("idle");
                      }}
                    >
                      Send another message
                    </Button>
                    <Button to="/docs" variant="ghost">
                      Read the docs
                      <ArrowRight size={15} aria-hidden="true" />
                    </Button>
                  </div>
                </div>
              ) : (
                <form onSubmit={submit} noValidate>
                  <SectionLabel>Send a message</SectionLabel>

                  <div className="mt-6 grid gap-5 sm:grid-cols-2">
                    <div>
                      <label
                        htmlFor="name"
                        className="text-[0.75rem] font-medium text-ink"
                      >
                        Your name
                      </label>
                      <input
                        id="name"
                        name="name"
                        type="text"
                        autoComplete="name"
                        value={values.name}
                        onChange={update("name")}
                        aria-invalid={Boolean(errors.name)}
                        aria-describedby={errors.name ? "name-error" : undefined}
                        placeholder="Rehana Ahmed"
                        className={fieldClass("name")}
                      />
                      {errors.name ? (
                        <p id="name-error" className="mt-1.5 text-[0.75rem] text-danger">
                          {errors.name}
                        </p>
                      ) : null}
                    </div>

                    <div>
                      <label
                        htmlFor="email"
                        className="text-[0.75rem] font-medium text-ink"
                      >
                        Email address
                      </label>
                      <input
                        id="email"
                        name="email"
                        type="email"
                        autoComplete="email"
                        value={values.email}
                        onChange={update("email")}
                        aria-invalid={Boolean(errors.email)}
                        aria-describedby={errors.email ? "email-error" : undefined}
                        placeholder="you@example.com"
                        className={fieldClass("email")}
                      />
                      {errors.email ? (
                        <p id="email-error" className="mt-1.5 text-[0.75rem] text-danger">
                          {errors.email}
                        </p>
                      ) : null}
                    </div>
                  </div>

                  <div className="mt-5">
                    <label
                      htmlFor="topic"
                      className="text-[0.75rem] font-medium text-ink"
                    >
                      What is this about?
                    </label>
                    <select
                      id="topic"
                      name="topic"
                      value={values.topic}
                      onChange={update("topic")}
                      className={cn(fieldClass("topic"), "appearance-none")}
                    >
                      {topics.map((topic) => (
                        <option key={topic.value} value={topic.value}>
                          {topic.label}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div className="mt-5">
                    <label
                      htmlFor="message"
                      className="text-[0.75rem] font-medium text-ink"
                    >
                      Message
                    </label>
                    <textarea
                      id="message"
                      name="message"
                      rows={6}
                      value={values.message}
                      onChange={update("message")}
                      aria-invalid={Boolean(errors.message)}
                      aria-describedby={errors.message ? "message-error" : "message-hint"}
                      placeholder="Tell us the router model, what you tried, and what happened."
                      className={cn(fieldClass("message"), "resize-y")}
                    />
                    {errors.message ? (
                      <p id="message-error" className="mt-1.5 text-[0.75rem] text-danger">
                        {errors.message}
                      </p>
                    ) : (
                      <p id="message-hint" className="mt-1.5 text-[0.6875rem] text-faint">
                        Please do not include passwords or other secrets.
                      </p>
                    )}
                  </div>

                  <div className="mt-7 flex flex-wrap items-center gap-4">
                    <Button type="submit" disabled={status === "sending"}>
                      {status === "sending" ? "Sending…" : "Send message"}
                      {status === "sending" ? null : (
                        <ArrowRight size={15} aria-hidden="true" />
                      )}
                    </Button>
                    <p className="text-[0.6875rem] text-muted">
                      We use your address only to reply to this message.
                    </p>
                  </div>
                </form>
              )}
            </div>

            <aside className="lg:border-l lg:border-line lg:pl-12">
              <SectionLabel>Direct lines</SectionLabel>

              <div className="mt-6">
                {channels.map(([label, email, note]) => (
                  <div key={email} className="border-t border-line py-4">
                    <div className="font-mono text-[0.5625rem] uppercase tracking-[0.12em] text-faint">
                      {label}
                    </div>
                    <a
                      href={`mailto:${email}`}
                      className="mt-1.5 inline-block font-mono text-[0.8125rem] text-ink underline decoration-line-strong underline-offset-4 hover:decoration-ink"
                    >
                      {email}
                    </a>
                    <p className="mt-1 text-[0.75rem] text-muted">{note}</p>
                  </div>
                ))}
              </div>

              <div className="mt-8 rounded-md border border-line bg-paper-raised p-5">
                <h2 className="text-[0.875rem] font-medium text-ink">
                  Reporting a vulnerability?
                </h2>
                <p className="mt-2 text-[0.8125rem] leading-relaxed text-muted">
                  Read the disclosure policy first: it lists scope, safe harbour
                  and what we commit to in return. Do not include exploit details
                  in a public issue.
                </p>
                <a
                  href="/responsible-disclosure"
                  className="mt-4 inline-block text-[0.8125rem] text-ink underline decoration-line-strong underline-offset-4 hover:decoration-ink"
                >
                  Responsible disclosure policy
                </a>
              </div>

              <div className="mt-8">
                <h2 className="font-mono text-[0.625rem] uppercase tracking-[0.14em] text-faint">
                  Registered address
                </h2>
                <p className="mt-2 text-[0.8125rem] leading-relaxed text-muted">
                  MDefender Route
                  <br />
                  Dhaka, Bangladesh
                </p>
              </div>
            </aside>
          </div>
        </div>
      </section>
    </>
  );
}
