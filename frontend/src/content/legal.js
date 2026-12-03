export const legalDocs = {
  privacy: {
    title: "Privacy policy",
    updated: "12 November 2026",
    summary:
      "DNS protection requires seeing domain lookups. This policy states exactly what we see, why, how long we keep it, and what we refuse to do with it.",
    sections: [
      {
        id: "what-we-collect",
        heading: "What we collect",
        body: [
          "We collect three categories of data: account data you give us, network configuration you create, and DNS event metadata generated while protection is active.",
        ],
        list: [
          "Account: name, email address, hashed password, authentication provider, locale and timezone.",
          "Networks: network name, type, router brand and model, assigned DNS addresses, linked public IP addresses.",
          "DNS events: the queried domain name, the decision (allowed, blocked, rewritten), the detection layer and reason, the responding device identifier, and the response time.",
          "Billing: plan, status, and identifiers from our payment processor. Card numbers never reach our servers.",
          "Support: messages you send us and the attachments you choose to include.",
        ],
      },
      {
        id: "what-we-do-not-collect",
        heading: "What we do not collect",
        body: [
          "We do not inspect page content, and we do not log full URLs, search terms, form data, or the contents of any connection. DNS tells us which domain a device asked about — not which page it opened.",
        ],
        list: [
          "No full URL paths, query strings or page contents.",
          "No traffic payloads, no deep packet inspection.",
          "No keystrokes, screenshots, camera or microphone access.",
          "No advertising identifiers and no cross-site tracking.",
          "No sale of personal data, ever.",
        ],
      },
      {
        id: "why",
        heading: "Why we process it",
        body: [
          "We process account and network data to provide the service you asked for (contract). We process DNS event metadata to apply your filtering rules, show you what happened, and detect abuse of the resolver (legitimate interest and contract). We process billing data to meet tax and accounting obligations (legal obligation).",
          "We do not use DNS data to build advertising profiles, and we do not train third-party models on it.",
        ],
      },
      {
        id: "retention",
        heading: "How long we keep it",
        body: [
          "Raw DNS events default to 7 days and can be lowered to 1 day in settings. Daily aggregates are kept for 90 days. Account and network records are kept while your account is open, then deleted within 30 days of closure. Billing records are kept for 7 years where tax law requires it.",
          "Backups roll off within 30 days. See the data retention policy for the full schedule.",
        ],
      },
      {
        id: "sharing",
        heading: "Who we share it with",
        body: [
          "We use a small set of processors: cloud infrastructure in your selected region, a payment processor, and an email delivery provider. Each is bound by a data processing agreement and may only process data on our instructions.",
          "We disclose data to authorities only when legally compelled, and we publish the number of requests we receive in our transparency summary where law permits.",
        ],
      },
      {
        id: "rights",
        heading: "Your rights",
        body: [
          "You can access, correct, export or delete your data from account settings, or by writing to privacy@mdefenderroute.com. Export produces a machine-readable archive of your account, networks, rules and retained events.",
          "Where processing relies on consent, you can withdraw it at any time. You also have the right to object to processing based on legitimate interest, and to lodge a complaint with your local data protection authority.",
        ],
      },
      {
        id: "children",
        heading: "Children",
        body: [
          "Accounts are for adults. Family profiles and child device groups are created and controlled by the account holder, who is responsible for the lawful basis of monitoring devices in their household. We do not knowingly create accounts for children under 16.",
        ],
      },
      {
        id: "contact",
        heading: "Contact",
        body: [
          "Privacy questions: privacy@mdefenderroute.com. Security reports: security@mdefenderroute.com. Postal address is available on request for legal notices.",
        ],
      },
    ],
  },

  terms: {
    title: "Terms of service",
    updated: "12 November 2026",
    summary:
      "The agreement between you and MDefender Route. It describes what the service does, what it does not do, and the rules that apply to both sides.",
    sections: [
      {
        id: "service",
        heading: "1. The service",
        body: [
          "MDefender Route is a DNS filtering service. It resolves domain lookups for networks you register and returns an answer based on your rules and our threat intelligence. It does not proxy traffic, inspect payloads, or act as a firewall appliance.",
          "Protection is applied at the domain resolution layer. Traffic that bypasses DNS — a VPN, a browser's encrypted DNS resolver, a hardcoded IP address, or an application using its own transport — is outside the scope of what the service can filter. We show the enforcement level of each network in the dashboard.",
        ],
      },
      {
        id: "accounts",
        heading: "2. Accounts",
        body: [
          "You must be at least 18 years old to create an account. You are responsible for keeping credentials secure and for all activity under your account. Notify us immediately if you believe your account has been compromised.",
          "You may create one account per person. Organisation accounts may invite members according to the plan limits.",
        ],
      },
      {
        id: "acceptable-use",
        heading: "3. Acceptable use",
        body: [
          "You may not use the resolver to attack, scan or overload any system, to run an open or public resolver, or to circumvent rate limits. Use of the service for unlawful filtering of protected speech, or to surveil individuals without a lawful basis, is prohibited. The acceptable use policy forms part of these terms.",
        ],
      },
      {
        id: "billing",
        heading: "4. Plans, billing and cancellation",
        body: [
          "Plans are billed monthly or yearly in advance. Prices are shown in USD and may be converted at checkout. Yearly plans renew automatically unless cancelled before the renewal date.",
          "You can cancel at any time from billing settings; access continues until the end of the paid period. Refunds follow the refund policy. We may change prices with at least 30 days' notice before your next renewal.",
        ],
      },
      {
        id: "availability",
        heading: "5. Availability",
        body: [
          "We target 99.9% monthly availability for the resolver on paid plans and 99.95% for enterprise agreements. Targets are not a warranty on free plans. Planned maintenance is announced in advance where it may affect resolution.",
          "If the resolver is unavailable, your router continues to use the configured upstream behaviour; we document what happens during an outage in the documentation.",
        ],
      },
      {
        id: "liability",
        heading: "6. Liability",
        body: [
          "The service is provided on an as-is basis. To the maximum extent permitted by law, our aggregate liability is limited to the amount you paid in the twelve months before the claim, and we are not liable for indirect or consequential loss.",
          "Nothing in these terms excludes liability that cannot be excluded by law, including for death, personal injury or fraud.",
        ],
      },
      {
        id: "termination",
        heading: "7. Suspension and termination",
        body: [
          "We may suspend a network that is used to abuse the resolver or that creates a security risk, with notice where practical. You may close your account at any time; we delete data according to the retention policy.",
        ],
      },
      {
        id: "changes",
        heading: "8. Changes and governing law",
        body: [
          "We will notify you of material changes at least 30 days before they take effect. Continued use after that date constitutes acceptance. These terms are governed by the laws of Bangladesh, without prejudice to consumer rights you have in your country of residence.",
        ],
      },
    ],
  },

  security: {
    title: "Security policy",
    updated: "12 November 2026",
    summary:
      "How the resolver, the control plane and your data are protected — and, just as importantly, the limits of DNS-layer protection.",
    sections: [
      {
        id: "architecture",
        heading: "Architecture",
        body: [
          "The data plane and the control plane are separate services. The resolver holds a compiled rule snapshot in memory and never queries the database while answering a lookup. The dashboard API cannot reach the resolver's memory directly; rule changes are published through a versioned channel and loaded atomically.",
          "Resolver nodes run with the minimum privileges required to bind port 53, answer DNS over UDP, TCP, TLS and HTTPS, and write batched events. No shell access is exposed to the public network.",
        ],
      },
      {
        id: "encryption",
        heading: "Encryption",
        body: [
          "DNS over HTTPS and DNS over TLS are supported on every plan. Plain DNS on port 53 is unencrypted by design — it is the protocol your router speaks — and we state that plainly rather than implying otherwise.",
          "Data at rest is encrypted with AES-256. Backups are encrypted with separate keys. Secrets are stored in a managed secret store and rotated on a schedule.",
        ],
      },
      {
        id: "access",
        heading: "Access control",
        body: [
          "Staff access to production is role-based, time-bound and logged. Two-factor authentication is mandatory for all internal accounts. Customer data is accessed only with a documented support reason, and the access is recorded in an audit trail.",
          "Passwords are hashed with Argon2id. Sessions use short-lived access tokens and rotating refresh tokens; reuse of a rotated token revokes the session family.",
        ],
      },
      {
        id: "abuse",
        heading: "Abuse prevention",
        body: [
          "The resolver answers only for registered networks. Queries from unknown source addresses or unknown DoH keys are refused rather than resolved. Per-network rate limits and anycast filtering protect against reflection and amplification abuse.",
          "We monitor for open-resolver behaviour and will suspend a network that is used to attack third parties.",
        ],
      },
      {
        id: "incident",
        heading: "Incident response",
        body: [
          "Security incidents are triaged within one hour during business hours and within four hours otherwise. If an incident affects your data, we notify affected account holders without undue delay and within 72 hours of confirmation, with what happened, what data was involved, and what we changed.",
          "We publish post-incident summaries for incidents that affect availability.",
        ],
      },
      {
        id: "limits",
        heading: "What this service does not do",
        body: [
          "DNS filtering cannot stop malware that is already on a device, traffic that never performs a DNS lookup, or an attacker who controls the device's resolver settings. It is one layer. It is a strong layer for the threats it covers, and we describe it as nothing more.",
        ],
        list: [
          "It does not inspect encrypted traffic.",
          "It does not block direct-to-IP connections or hardcoded resolvers.",
          "It does not replace endpoint protection or a network firewall.",
          "It does not guarantee that every malicious domain is known in advance.",
        ],
      },
      {
        id: "disclosure",
        heading: "Reporting a vulnerability",
        body: [
          "Email security@mdefenderroute.com with steps to reproduce. We acknowledge within two business days, aim to resolve critical issues within 30 days, and will credit you if you wish. Our responsible disclosure policy sets out scope and safe harbour.",
        ],
      },
    ],
  },

  "acceptable-use": {
    title: "Acceptable use policy",
    updated: "12 November 2026",
    summary:
      "The resolver is a shared piece of internet infrastructure. These are the behaviours that keep it safe for everyone.",
    sections: [
      {
        id: "prohibited",
        heading: "Prohibited use",
        body: ["You may not use MDefender Route to:"],
        list: [
          "Operate an open, public or recursive resolver for parties outside your registered networks.",
          "Launch or amplify denial-of-service attacks, including DNS reflection or amplification.",
          "Scan, probe or attempt to gain unauthorised access to any system.",
          "Distribute malware, phishing infrastructure or command-and-control domains.",
          "Circumvent rate limits, authentication or plan limits.",
          "Resell or white-label the service without a signed partner agreement.",
          "Monitor individuals without a lawful basis, or filter content to discriminate unlawfully.",
        ],
      },
      {
        id: "responsibilities",
        heading: "Your responsibilities",
        body: [
          "You are responsible for the networks you register and for who can administer them. Keep the router's DNS configuration under your control, and remove networks you no longer operate.",
          "If you manage a school or organisation, tell the people on the network what is filtered and why. Transparency is part of running a fair network.",
        ],
      },
      {
        id: "enforcement",
        heading: "Enforcement",
        body: [
          "We investigate reports of abuse. Depending on severity we may rate-limit, suspend a network, or terminate an account. Where a fix is possible and the risk is low, we contact the account holder first.",
        ],
      },
    ],
  },

  cookies: {
    title: "Cookie policy",
    updated: "12 November 2026",
    summary:
      "We use the smallest set of cookies that can keep you signed in. There are no advertising cookies on this site.",
    sections: [
      {
        id: "essential",
        heading: "Strictly necessary",
        body: [
          "These keep the product working and cannot be switched off: a session cookie that identifies your signed-in session, a CSRF token that protects form submissions, and a preference cookie that remembers your interface mode (simple or advanced).",
        ],
      },
      {
        id: "analytics",
        heading: "Analytics",
        body: [
          "If we enable product analytics, it is aggregate and privacy-preserving: no cross-site identifiers, no advertising signals, and IP addresses are truncated before storage. You can opt out in account settings.",
        ],
      },
      {
        id: "third-party",
        heading: "Third-party cookies",
        body: [
          "The public site embeds no advertising or social tracking pixels. The billing portal may set cookies from our payment processor during checkout; those are governed by the processor's own policy.",
        ],
      },
      {
        id: "control",
        heading: "Managing cookies",
        body: [
          "You can clear or block cookies in your browser. Blocking the session cookie will sign you out and prevent the dashboard from working.",
        ],
      },
    ],
  },

  refund: {
    title: "Refund policy",
    updated: "12 November 2026",
    summary:
      "If the service does not do what this site says it does, ask for your money back.",
    sections: [
      {
        id: "first-purchase",
        heading: "First purchase",
        body: [
          "New paid subscriptions can be refunded in full within 14 days of the first payment, no questions asked, provided the account has not been suspended for abuse.",
        ],
      },
      {
        id: "renewals",
        heading: "Renewals",
        body: [
          "Renewal charges can be refunded within 7 days if the subscription was not used in that period. After that, the charge covers the period already served.",
        ],
      },
      {
        id: "annual",
        heading: "Annual plans",
        body: [
          "Annual plans cancelled after 30 days are refunded pro rata for unused full months, minus any discount already applied. Promotional credits are not refundable in cash.",
        ],
      },
      {
        id: "enterprise",
        heading: "Enterprise agreements",
        body: [
          "Enterprise and ISP agreements follow the refund and termination terms in the signed order form, which override this policy.",
        ],
      },
      {
        id: "how",
        heading: "How to request",
        body: [
          "Email billing@mdefenderroute.com from the account address with the invoice number. Refunds are returned to the original payment method within 10 business days.",
        ],
      },
    ],
  },

  "data-retention": {
    title: "Data retention policy",
    updated: "12 November 2026",
    summary:
      "A schedule of what we keep, for how long, and why. Defaults are short on purpose.",
    sections: [
      {
        id: "schedule",
        heading: "Retention schedule",
        body: ["The table below states the default period for each category of data."],
        table: {
          head: ["Data", "Purpose", "Default retention"],
          rows: [
            ["Raw DNS events", "Live activity, filtering decisions", "7 days (configurable 1–30)"],
            ["Daily aggregates", "Charts, reports, usage", "90 days"],
            ["Account and profile", "Service delivery", "Account lifetime + 30 days"],
            ["Authentication sessions", "Security, sign-in", "90 days or until revoked"],
            ["Audit log", "Security investigations", "12 months"],
            ["Billing records", "Tax and accounting", "7 years"],
            ["Support conversations", "Resolving your issue", "24 months"],
            ["Backups", "Disaster recovery", "30 days rolling"],
          ],
        },
      },
      {
        id: "control",
        heading: "Your control",
        body: [
          "Raw event retention can be lowered to one day in network settings. Export is available at any time. Deleting a network deletes its rules immediately and its events within 24 hours; backups roll off within 30 days.",
        ],
      },
      {
        id: "legal",
        heading: "Legal holds",
        body: [
          "Where a valid legal request requires preservation, affected records are excluded from deletion until the matter closes. We notify the account holder unless prohibited by law.",
        ],
      },
    ],
  },

  "responsible-disclosure": {
    title: "Responsible disclosure policy",
    updated: "12 November 2026",
    summary:
      "We want to hear about vulnerabilities before anyone else does. Here is the scope, the process, and our commitment to you.",
    sections: [
      {
        id: "scope",
        heading: "In scope",
        list: [
          "The resolver: dns.mdefenderroute.com (UDP/TCP 53, DoT 853, DoH 443).",
          "The web application and dashboard.",
          "The public API.",
          "Authentication, session handling and billing flows.",
        ],
      },
      {
        id: "out-of-scope",
        heading: "Out of scope",
        list: [
          "Denial-of-service or volumetric testing.",
          "Social engineering of staff or customers.",
          "Physical attacks.",
          "Third-party services we use, unless the issue affects our data.",
          "Reports from automated scanners without a demonstrated impact.",
        ],
      },
      {
        id: "process",
        heading: "Process",
        body: [
          "Email security@mdefenderroute.com with a description, reproduction steps and impact. Encrypt sensitive details with our PGP key, published at /.well-known/security.txt.",
          "We acknowledge within two business days, keep you updated, and aim to fix critical issues within 30 days. We ask for 90 days before public disclosure, or sooner by mutual agreement.",
        ],
      },
      {
        id: "safe-harbour",
        heading: "Safe harbour",
        body: [
          "If you act in good faith, stay within scope, avoid privacy violations and data destruction, and give us reasonable time to respond, we will not pursue legal action and will treat your research as authorised. We will credit you publicly if you wish.",
        ],
      },
    ],
  },
};
