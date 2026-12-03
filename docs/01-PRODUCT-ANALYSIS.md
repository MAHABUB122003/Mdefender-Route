# MDefender Route — Product & Technical Analysis

**Version:** 1.0 · **Date:** 2026-11-12 · **Status:** Historical baseline; superseded by current implementation notes
**Author:** Product & Engineering · **Scope:** Audit of existing assets → product definition → build strategy

> **বর্তমান অবস্থার নোট:** এই অডিটটি বর্তমান frontend/backend/engine সম্পূর্ণ হওয়ার আগের snapshot।
> এখানে “backend খালি”, “frontend scaffold”, এবং পুরোনো PoC কোড সম্পর্কে যে কথাগুলো আছে সেগুলো
> এখন আর বর্তমান অবস্থা নয়। বর্তমান ফিচার, বাস্তব সীমাবদ্ধতা, ডেটা-গ্যাপ, বাংলাদেশে deployment
> ও launch gate-এর জন্য [`06-DEPLOYMENT-AND-DATA-PROPOSAL.md`](./06-DEPLOYMENT-AND-DATA-PROPOSAL.md)
> দেখুন; চলতি build status [`README.md`](../README.md)-এ।
>
> **এক নজরে:** আপনি যা বানাতে চাইছেন সেটা একটি **DNS-লেয়ার নেটওয়ার্ক সিকিউরিটি SaaS** —
> রাউটারের DNS পয়েন্ট করে দিলেই পুরো বাড়ি/স্কুল/অফিসের সব ডিভাইস একসাথে ফিল্টার হয়, কোনো
> অ্যাপ ইনস্টল ছাড়াই। আপনার কাছে ইতিমধ্যেই **৫২.৪ লাখ ডোমেইনের ডেটাসেট + ৪-লেয়ার ইঞ্জিন +
> SafeSearch এনফোর্সমেন্ট** আছে — যা একটি দুর্দান্ত ভিত্তি। কিন্তু বর্তমান কোডটি *single-node
> prototype*, SaaS নয়। নিচে ঠিক কী আছে, কী নেই, কোথায় কোড ভাঙা, এবং বাস্তবে কী কী সীমাবদ্ধতা
> মেনে ডিজাইন করতে হবে — সব যাচাই করে লেখা হয়েছে।

---

## 1. আপনি আসলে কী বানাতে চাইছেন

এক লাইনে: **"রাউটারের DNS-এ বসানো একটি AI ফায়ারওয়াল, যা বাড়ি থেকে স্কুল-অফিস পর্যন্ত
সব ডিভাইসকে একসাথে রক্ষা করে — এবং যা একজন অভিভাবকও চালাতে পারে, একজন নেটওয়ার্ক অ্যাডমিনও
নিয়ন্ত্রণ করতে পারে।"**

এটি তিনটি আলাদা পণ্যের সমষ্টি, এবং তিনটিকেই একসাথে ভাবতে হবে:

| স্তর | পণ্য | কে ব্যবহার করে | সফলতার মাপকাঠি |
|---|---|---|---|
| **1. Trust layer** | পাবলিক ওয়েবসাইট, প্রাইসিং, লিগ্যাল, ডকুমেন্টেশন | সবাই | ভিজিটর → সাইনআপ কনভার্শন |
| **2. Control plane** | ড্যাশবোর্ড (নেটওয়ার্ক, রুলস, ফ্যামিলি, লগ, বিলিং) | অভিভাবক, IT অ্যাডমিন | DNS ভেরিফাই ≤ 10 মিনিটে |
| **3. Data plane** | DNS রিজলভার + ৫-লেয়ার ইঞ্জিন + ইভেন্ট পাইপলাইন | (মেশিন) | p95 latency, uptime, FP rate |

বেশিরভাগ প্রতিযোগী (NextDNS, CleanBrowsing, Cloudflare for Families, OpenDNS) শুধু ২ ও ৩-এ
শক্তিশালী, ১-এ দুর্বল বা জটিল। আপনার সুযোগ: **তিনটিই একসাথে সহজ + সৎ + আঞ্চলিকভাবে প্রাসঙ্গিক**।

---

## 2. বর্তমানে হাতে যা আছে (যাচাই করা ইনভেন্টরি)

সব সংখ্যা ফাইল স্ক্যান করে বের করা, অনুমান নয়।

### 2.1 ডেটাসেট — `Datasets/dataset_domains.csv`

| মেট্রিক | মান |
|---|---|
| ফাইল সাইজ | 258,637,448 bytes (≈ 246.7 MB) |
| মোট রো | **5,240,600** (সম্পূর্ণ ইউনিক, ০ ডুপ্লিকেট) |
| Columns | `domain, label, category, domain_length, tld` |
| Threat (label=1) | **4,990,956** (95.23%) |
| Safe (label=0) | **249,644** (4.77%) |

**ক্যাটাগরি বিভাজন (গুরুত্বপূর্ণ):**

| Category | Count | Share of threats |
|---|---:|---:|
| MALWARE_PHISHING | 3,415,589 | 68.4% |
| ADULT | 1,545,697 | 31.0% |
| GAMBLING | 28,959 | 0.58% |
| ADS_TRACKER | 710 | 0.01% |
| VPN_BYPASS | **1** | 0.00% |

**TLD বিতরণ:** `.com` 925k, `.net` 105k, `.ru` 91k, `.nl` 83k, `.de` 81k, `.fr` 79k,
`.uk` 65k, `.br` 61k, `.be` 60k, `.co` 60k, `.in` 59k, `.tr` 58k — অর্থাৎ ডেটা
বিশ্বজনীন, শুধু বাংলাদেশ-কেন্দ্রিক নয়। ভালো দিক: আন্তর্জাতিক লঞ্চের জন্য প্রস্তুত।

**সাবডোমেইন ঘনত্ব:** `tumblr.com` সাফিক্সে ১,৬৮,২৩১ রো, `blogspot.com`-এ ৬৪,৫৮৬ রো —
অর্থাৎ ডেটাসেটটি URL/হোস্ট-লেভেল ব্লকলিস্ট থেকে এসেছে (অ্যাডাল্ট ব্লগ, স্প্যাম ব্লগ)।
এটি বাস্তবসম্মত, কিন্তু এতে "রুট ডোমেইন" সংখ্যা অনেক কম — নিচে ৩.১ দেখুন।

### 2.2 কম্পাইল করা আর্টিফ্যাক্ট

| ফাইল | সাইজ | কী |
|---|---|---|
| `signatures.bin` | 225.5 MB | Pickle: Bloom filter + `{domain: category}` dict + safe set |
| `firewall_ml_model.pkl` | 498 KB | স্কিট-লার্ন পাইপলাইন (TF-IDF char n-gram + লিনিয়ার ক্লাসিফায়ার) |
| `app_signatures.json` | 1.8 KB | ৬টি "অ্যাপ" গ্রুপের হাতে লেখা ডোমেইন লিস্ট (TikTok, Gaming, Social…) |

### 2.3 কোড (Python)

| মডিউল | কাজ | অবস্থা |
|---|---|---|
| `signature_engine.py` | Bloom filter + exact/suffix match | কার্যকর, কিন্তু `pickle` লোড ব্লকিং |
| `multilayer_engine.py` | ৪-লেয়ার পাইপলাইন (whitelist → static → regex → ML) | **ভাঙা** (§4.2) |
| `ml_engine.py` | `ProductionMLClassifier` inference | কার্যকর |
| `dns_server.py` | UDP:53 PoC DNS সার্ভার | **ভাঙা** (§4.1), এবং অনিরাপদ |
| `train_ml_model.py` | ট্রেনিং স্ক্রিপ্ট | আছে (মেট্রিক্স আর্টিফ্যাক্ট নেই) |
| `dashboard_app.py` | stdlib HTTP সার্ভার, hardcoded stats | ডেমো-প্রোটোটাইপ |
| `guardiq_dashboard.html` | একক-ফাইল UI ডেমো | ডিজাইন রেফারেন্স হিসেবে কাজে লাগবে |

### 2.4 অ্যাপ্লিকেশন

| ফোল্ডার | অবস্থা |
|---|---|
| `frontend/` | Vite + React 19 + Tailwind v4 scaffold — **অ্যাপ নেই** (হ্যালো ওয়ার্ল্ড) |
| `backend/` | **সম্পূর্ণ খালি** |
| `docs/` | এই ডকুমেন্ট দিয়ে শুরু |

---

## 3. Claim vs Reality — সৎ অডিট

আপনার `PROJECT_PROPOSAL.md`-এ যে দাবিগুলো আছে, সেগুলো লঞ্চের আগে ঠিক করতে হবে।
বিনিয়োগকারী বা কাস্টমার প্রশ্ন করলে ভাঙবে এমন দাবি রাখা যাবে না।

| # | দাবি | বাস্তবতা | করণীয় |
|---|---|---|---|
| 3.1 | "5.24M audited threat domains" | ৫২.৪ লাখ **হোস্ট/সাবডোমেইন** রো সত্য। কিন্তু এদের অনেকগুলো একই রুট ডোমেইনের অধীন (tumblr blogs, blogspot)। রুট ডোমেইন বিবেচনায় সংখ্যা অনেক ছোট হবে। | পাবলিক কপিতে "5.2M+ blocked hosts · 300K+ root domains" এভাবে বলুন। স্ক্রিপ্ট দিয়ে exact রুট কাউন্ট বের করুন। |
| 3.2 | "0.00% false positive across top infrastructure" | রিপোতে কোনো অডিট স্ক্রিপ্ট বা রিপোর্ট নেই (`deep_audit_dataset.py` উল্লেখ আছে কিন্তু ফাইল নেই)। অযাচাইযোগ্য। | `tools/audit_dataset.py` বানিয়ে Tranco Top-10K নমুনায় FPR মাপুন। ফলাফল ছাড়া "0%" বলবেন না। |
| 3.3 | "ML 99.82% accuracy" | মডেল ফাইল আছে, কিন্তু টেস্ট-স্প্লিট/মেট্রিক্স আর্টিফ্যাক্ট নেই। 95:5 imbalance-এ accuracy অর্থহীন। | Precision/Recall/FPR @ threshold রিপোর্ট করুন, held-out set-এ। `reports/ml-eval.md` জেনারেট করুন। |
| 3.4 | "0.012 ms lookup, 79,000 q/s/core" | Python-এ Bloom lookup দ্রুত, কিন্তু দাবিটা রিপ্রোডিউস করার বেঞ্চমার্ক স্ক্রিপ্ট নেই। নেটওয়ার্ক+Redis+Mongo সহ বাস্তব p95 ভিন্ন হবে। | মার্কেটিংয়ে সংখ্যা নয়, "no perceptible page-load impact" বলুন। ড্যাশবোর্ডে **সত্যিকারের** p95 দেখান। |
| 3.5 | "Anti-VPN protection" | ডেটাসেটে VPN_BYPASS = **১টি** ডোমেইন। DNS দিয়ে VPN ব্লক হয় না — VPN ট্রাফিক DNS দেখেই না। | "Known VPN/proxy/DoH endpoints ব্লক + রাউটার ফায়ারওয়াল রুল + অ্যাপ-লেভেল গাইড" — এভাবে সৎভাবে ফ্রেম করুন। |
| 3.6 | "100% protection / 100% devices" | DNS ফিল্টারিং শুধু ডোমেইন-রিজোলিউশন স্তর। IP-direct, DoH, ECH, VPN বাইপাস করে। | "Protects every device — no app install" বলা যাবে, "100% protection" নয়। §6 দেখুন। |
| 3.7 | "ISP-grade / white-label" | কোডে multi-tenancy নেই। | Phase 9-এ রাখুন, এখন "Enterprise (waitlist)"। |

**নীতি:** যে সংখ্যাই দেখাবেন, সেটি `reports/` ফোল্ডারের একটি ফাইল থেকে আসবে — হাতে লেখা নয়।

---

## 4. কোড-লেভেল ফাইন্ডিংস (ঠিক করার তালিকা)

### 4.1 `dns_server.py` — চলবেই না
```python
from ml_engine import MLThreatClassifier   # ❌ ml_engine-এ ক্লাসের নাম ProductionMLClassifier
```
→ `ImportError`। অর্থাৎ বর্তমান DNS PoC আসলে চালু হয় না। এছাড়া:

- **Open resolver ঝুঁকি:** কোনো ACL নেই, `0.0.0.0` বাইন্ড করলে যে কেউ ব্যবহার করতে পারবে →
  DNS amplification DDoS-এ আপনার সার্ভার অস্ত্র হয়ে যাবে। **লঞ্চ ব্লকার।**
- `cache` dict unbounded → দীর্ঘ রানে মেমরি লিক।
- শুধু `A` রেকর্ড ব্লক হয়, `AAAA` নয় → **IPv6 বাইপাস**।
- TCP/53 fallback নেই, EDNS0/TC handling নেই, DNSSEC নেই।
- SafeSearch হার্ডকোড করা IP → ভঙ্গুর; CNAME করা উচিত।
- Thread-per-request মডেল → প্রোডাকশনে নয়।

### 4.2 `multilayer_engine.py`
- `self.ml_threshold` কোথাও ডিফাইন করা নেই, অথচ `evaluate_ml_layer()`-এ ব্যবহৃত →
  `AttributeError` (মেথডটি dead code, `inspect_domain` ব্যবহার করে না)।
- `stats` কী-গুলোর নাম (`layer1_static_hits` ইত্যাদি) আসলে ব্যবহৃত লেয়ার নামের সাথে মেলে না।
- Whitelist লুপ O(n) — ২৫টি ডোমেইনে ঠিক আছে, স্কেলে নয়।

### 4.3 `signature_engine.py`
- 225 MB pickle প্রতিটি ওয়ার্কারে লোড = ধীর কোল্ড স্টার্ট, ~1 GB+ RAM (Python dict overhead)।
  মাল্টি-টেন্যান্ট ক্লাউডে এটি চলবে না → **Redis + shared memory / mmap / নতুন ফরম্যাট** দরকার।
- Bloom filter immutable — নতুন থ্রেট যোগ হলে rebuild ছাড়া উপায় নেই।
- `BloomFilterClass = None` dead code।

### 4.4 `ml_engine.py`
- `pickle.load` = arbitrary code execution ঝুঁকি যদি ফাইল টেম্পার হয় → শুধু নিজের আর্টিফ্যাক্ট,
  hash verify, অথবা ONNX-এ এক্সপোর্ট।
- Threshold 0.88 hardcoded → env/config-এ নিন, per-category calibrate করুন।

### 4.5 `dashboard_app.py` / HTML
- সব সংখ্যা hardcoded, কোনো persistence/auth নেই। UI প্যাটার্ন হিসেবে ভালো, কোড হিসেবে নয়।

**সিদ্ধান্ত:** এই কোডগুলো **নতুন architecture-এ পোর্ট হবে**, জোড়াতালি দেওয়া হবে না।
ডেটাসেট ও ML মডেলই আসল মূল্যবান সম্পদ — সেগুলোই বহন করব।

---

## 5. Gap Analysis — SaaS হতে কী কী লাগবে

আপনার স্পেসিফিকেশনের ২৫টি ডেলিভারেবলের বিপরীতে যা কিছু এখনো **শূন্য থেকে** বানাতে হবে:

| ক্ষেত্র | আছে? | দরকার |
|---|---|---|
| Auth (email+Google+2FA+verify+reset) | ❌ | FastAPI + JWT/refresh rotation + Argon2id + OAuth + TOTP |
| Multi-tenant data model | ❌ | User → Org → Network → Device/Rule/Event |
| Per-network DNS identity | ❌ | `dns.mdefender.io` anycast + `/dns-query/<key>` DoH + linked-IP |
| Rule store & sync | ❌ | Mongo (durable) → Redis (hot) → resolver (pub/sub version) |
| Category engine mapping | আংশিক | ডেটাসেটের ৫ ক্যাটাগরি → পণ্যের ১২ ক্যাটাগরি + subcategory taxonomy |
| Rule priority/conflict resolver | ❌ | deterministic precedence + explain API |
| Event pipeline | ❌ | batched writes, TTL, aggregation (hourly/daily rollups) |
| Dashboard UI | ❌ | এক SPA, mode-aware, ১৯টি সেকশন |
| Public website | ❌ | ১১+ পেজ, pricing, legal |
| Billing & entitlements | ❌ | Stripe-ready, plan gating, invoices |
| Notifications | ❌ | in-app + email, prefs, dedupe |
| Observability | ❌ | metrics, tracing, SLO, resolver health |
| Docs & support | ❌ | router guide per model, API docs |
| Legal/compliance | ❌ | ৮টি ডকুমেন্ট, DPA, retention policy |

---

## 6. বাস্তব টেকনিক্যাল সত্য (এগুলো এড়িয়ে গেলে পণ্য মিথ্যা প্রতিশ্রুতি দেবে)

এটি এই ডকুমেন্টের সবচেয়ে গুরুত্বপূর্ণ অংশ। এই ৬টি বাস্তবতা ডিজাইনে স্বীকার করা হয়েছে।

### 6.1 DNS ফিল্টারিং = ঠিকানা-স্তরের ফিল্টারিং, পূর্ণ এনফোর্সমেন্ট নয়
DNS শুধু "এই নামের IP কী" বলে দেয়। যে অ্যাপ সরাসরি IP-তে যায়, অথবা নিজের DoH রিজলভার
ব্যবহার করে, সে ফিল্টার এড়িয়ে যাবে। বাস্তব উদাহরণ:
- Chrome/Edge/Firefox-এ **Secure DNS ডিফল্টে চালু** → ব্রাউজার আপনার রিজলভার এড়িয়ে যায়।
- `dns.google`, `cloudflare-dns.com` DoH এন্ডপয়েন্ট, VPN অ্যাপ, Tor।
- গেমিং অ্যাপের hardcoded IP, CDN-এর shared IP (IP ব্লক করলে বৈধ সাইটও ভাঙে)।

**ডিজাইন সিদ্ধান্ত:**
1. সমস্ত কপিতে "DNS-layer protection" বলুন, "complete firewall" নয়।
2. Setup flow-এ **Enforcement Level** দেখান: `DNS only` → `DNS + DoH/DoT block (router)` →
   `DNS + Agent (full enforcement)`. প্রতিটির জন্য কী কাজ করবে/করবে না স্পষ্ট লিখুন।
3. ব্রাউজার Secure DNS বন্ধ করার গাইড + router-level DoH ডোমেইন ব্লক।
4. Agent/connector (Phase 10) — যেখানে router-এ ফায়ারওয়াল রুল দেওয়া যায়।

### 6.2 IPv6 ডিফল্টে বাইপাস
রাউটার IPv6 DNS (DHCPv6/RDNSS) advertise করলে ডিভাইস IPv4 DNS এড়িয়ে যেতে পারে।
**অবশ্যই:** `AAAA` কুয়েরি হ্যান্ডেল, IPv6 DNS পেয়ার দেওয়া, setup-এ IPv6 চেকলিস্ট,
anti-bypass-এ IPv6 DNS leak test।

### 6.3 নেটওয়ার্ক চেনা IP দিয়ে ভঙ্গুর
CGNAT (বাংলাদেশে সাধারণ), ডায়নামিক PPPoE IP, একই IP-তে একাধিক নেটওয়ার্ক —
সবই সমস্যা। **সমাধান (তিনটি স্তর):**
1. **DoH path key** — `https://dns.mdefender.io/dns-query/<network_key>` (সবচেয়ে নির্ভরযোগ্য)
2. **Linked IP** — পাবলিক IP হোয়াইটলিস্ট, cron-এ আপডেট, পরিবর্তন হলে ইমেইল
3. **Connector heartbeat** — optional agent, প্রতি ৬০ সেকেন্ডে নেটওয়ার্ক আইডি নিশ্চিত করে

### 6.4 রাউটার সাপোর্ট ম্যাট্রিক্স বাস্তব
৯৫% কনজিউমার রাউটারে শুধু "static DNS" সেট করা যায় — সেটাই v1-এর প্রধান পথ।
কিছু মডেলে DNS ফিল্ড লুকানো/লক থাকে (ISP-provided ONT)। MikroTik/OpenWrt-এ DoH + firewall
rule সম্ভব → Advanced tier। **প্রতি ভেন্ডরের জন্য যাচাই করা ধাপে-ধাপে গাইড লাগবে**, অনুমান নয়।

| ভেন্ডর | DNS সেট | DoH | Firewall rules | v1 সাপোর্ট |
|---|---|---|---|---|
| TP-Link (Archer) | ✅ | ❌ | ❌ | DNS only |
| Tenda | ✅ (কিছু মডেলে লুকানো) | ❌ | ❌ | DNS only |
| Netgear | ✅ | ❌ | ❌ | DNS only |
| ASUS | ✅ | ✅ (Merlin/সাম্প্রতিক) | আংশিক | DNS / DoH |
| MikroTik RouterOS | ✅ | ✅ (v7) | ✅ | Advanced |
| OpenWrt | ✅ | ✅ | ✅ | Advanced (agent) |
| ISP ONT / Others | কিছুতে ❌ | ❌ | ❌ | গাইড + সাপোর্ট |

### 6.5 লেটেন্সি ও ইনফ্রা economics
প্রতি কুয়েরিতে Mongo write করলে খরচ ও লেটেন্সি দুটোই বিস্ফোরিত হবে।
**আর্কিটেকচার:** resolver → in-memory decision → Redis cache → async batched event queue
→ Mongo (aggregate + sample) → rollups. কুয়েরি পাথে কখনো Mongo নয়।
**infra:** anycast DNS (Dhaka + Singapore প্রথম), প্রতি রিজিওনে ২+ রেপ্লিকা, health-checked।

### 6.6 DNS লগ = সংবেদনশীল ডেটা
DNS ইতিহাস মানে ব্যবহারকারীর ব্রাউজিং ইতিহাস। এটি বিক্রি করলে বা বেশি দিন রাখলে
বিশ্বাস ও আইন দুটোই ভাঙবে। **ডিফল্ট:** ৭ দিন raw, ৯০ দিন aggregate, তারপর delete।
নীতিমালায় স্পষ্ট লিখুন, ইউজারকে retention কমাতে দিন, "no data sale" প্রতিশ্রুতি দিন।

---

## 7. প্রতিযোগিতা ও পজিশনিং

| প্লেয়ার | শক্তি | দুর্বলতা | আমাদের সুযোগ |
|---|---|---|---|
| NextDNS | শক্তিশালী, ডেভ-বান্ধব | UI জটিল, অভিভাবকের জন্য নয় | Simple Mode + পরিবার-কেন্দ্রিক UX |
| CleanBrowsing | সহজ, ফিল্টার-ফোকাসড | অ্যানালিটিক্স/ডিভাইস ম্যানেজমেন্ট দুর্বল | ডিভাইস-লেভেল ভিজিবিলিটি |
| Cloudflare 1.1.1.1 for Families | ফ্রি, দ্রুত | কন্ট্রোল/লগ/ক্যাটাগরি সীমিত | গভীর কন্ট্রোল + লগ |
| OpenDNS (Cisco) | এন্টারপ্রাইজ | ব্যয়বহুল, পুরনো UX | আধুনিক UX + দাম |
| ISP parental control | বান্ডলড | দুর্বল, বাইপাস সহজ | ISP-এর জন্য white-label |

**পজিশনিং বাক্য:** *"The firewall that lives in your router — protecting every device
on your network, without installing anything on any of them."*

**ডিফারেনশিয়েটর (৩টি, ধারালো):**
1. **Dual-mode, one dashboard** — Simple (অভিভাবক) ↔ Advanced (IT), একই ডেটা, ভিন্ন গভীরতা।
2. **Regional threat edge** — বাংলাদেশ/দক্ষিণ এশিয়ার বেটিং মিরর, লোকাল অ্যাডাল্ট ডোমেইন,
   বাংলা কনটেন্ট ক্যাটাগরি — 글로벌 প্লেয়াররা এখানে দুর্বল।
3. **Honest enforcement** — প্রতিটি সেটআপে দেখায় ঠিক কী এনফোর্স হচ্ছে, কী হচ্ছে না।
   সিকিউরিটি পণ্যে সততাই সবচেয়ে বড় ব্র্যান্ড অ্যাসেট।

---

## 8. Personas (ডিজাইনের ভিত্তি)

**১. রেহানা — অভিভাবক (Primary, Simple Mode)**
৩৮, দুই সন্তান (১২, ১৫), TP-Link Archer C6, নিজে IT জ্ঞান কম। চায়: "বাচ্চারা খারাপ কিছু
দেখবে না, রাতে ঘুমাবে।" ভয়: সেটআপ জটিল হবে, ইন্টারনেট স্লো হবে, ভুল করে নিজের সাইট ব্লক হবে।
**ডিজাইন প্রভাব:** ৩ ধাপের উইজার্ড, বড় টগল, বাংলা/ইংরেজি সহজ ভাষা, "কিছু ভাঙলে এক ক্লিকে আনব্লক"।

**২. আরিফ — স্কুল IT (Secondary, Advanced Mode)**
৪৫, ১২০ ডিভাইস, MikroTik, কম্পিউটার ল্যাব। চায়: বেলা ৮–৩ ট্রাফিক পলিসি, ল্যাব পিসি গ্রুপ আলাদা,
সাপ্তাহিক রিপোর্ট, লগ এক্সপোর্ট। ভয়: ভুল পলিসি অর্ডার, সাইলেন্ট ফেইল।
**ডিজাইন প্রভাব:** পলিসি priority, conflict detection, CSV export, API key।

**৩. নাবিলা — অফিস অ্যাডমিন**
৩২, ২৫ কর্মী, guest Wi-Fi আলাদা। চায়: গেস্ট নেটওয়ার্কে সোশ্যাল ব্লক, অফিস নেটওয়ার্ক খোলা,
মাসিক ইনভয়েস।

**৪. ISP প্রোডাক্ট লিড (Enterprise, পরে)**
চায়: white-label DNS, multi-tenant কনসোল, usage API, SLA।

---

## 9. v1 স্কোপ (যা আমরা প্রথমে বানাব) ও Non-goals

### v1-এ থাকবে (Must)
1. পাবলিক সাইট (Home, Features, Pricing, How it works, About, Contact, Docs, FAQ, ৮টি লিগ্যাল)
2. Auth — email/password + Google + verify + reset + 2FA + sessions
3. Single-page dashboard, Simple ও Advanced mode
4. Network তৈরি → DNS পেয়ার → রাউটার উইজার্ড (TP-Link, Tenda, MikroTik, Netgear, ASUS, OpenWrt, Other)
5. DNS verification (canary domain + live check), status states
6. ক্যাটাগরি ফিল্টারিং (১২), blacklist, whitelist, false-positive flow
7. Devices (DNS-inferred, router-ARP যেখানে সম্ভব), device rules
8. Live DNS activity log + event drawer + filters
9. AI engine inspector (৫ লেয়ার ব্যাখ্যা)
10. Family controls + schedules
11. Notifications, profile, sessions, billing (Stripe test mode), plan gating
12. FastAPI + Mongo backend, real DNS resolver (DoH + UDP), rule sync, event pipeline

### v1-এ থাকবে না (Non-goals — স্পষ্টভাবে বলব)
- Full DPI / packet inspection, per-app bandwidth control
- Endpoint antivirus, mobile VPN client
- ISP-scale multi-tenant console (শুধু design + read-only preview)
- Hardcoded IP-level threat blocking (CDN collateral damage)
- "100% bypass-proof" দাবি

---

## 10. সফলতার মাপকাঠি (KPIs)

| ধাপ | Metric | Target (v1) |
|---|---|---|
| Acquisition | Visitor → signup | ≥ 4% |
| Activation | Signup → DNS verified | ≥ 55% within 24h |
| Time-to-first-protection | Signup → first blocked query | < 10 min (median) |
| Reliability | Resolver availability | ≥ 99.95% |
| Speed | p95 resolver response | < 25 ms (regional) |
| Accuracy | False-positive appeal rate | < 1.5% of blocked queries |
| Retention | M1 paid retention | ≥ 85% |
| Trust | Support tickets / 100 accounts | < 8 |

---

## 11. উপসংহার ও সুপারিশ

1. **ভিত্তি ভালো, কিন্তু পণ্য শূন্য।** ডেটাসেট ও ML মডেল আসল সম্পদ; DNS সার্ভার ও ড্যাশবোর্ড
   নতুন করে লিখতে হবে — কারণ বর্তমান কোড চলে না এবং স্কেলে চলে না।
2. **প্রথম কাজ কোড নয়, সত্য যাচাই।** লঞ্চের আগে ডেটাসেট অডিট + ML eval রিপোর্ট বানাতে হবে,
   নাহলে মার্কেটিং দাবি ভেঙে পড়বে।
3. **DNS-কে এনফোর্সমেন্ট হিসেবে বিক্রি করবেন না।** "DNS + router rules + optional agent"
   — এই স্তরভিত্তিক সততাই আপনার ব্র্যান্ড।
4. **এক ড্যাশবোর্ড, দুই মোড।** এটি আপনার সবচেয়ে বড় UX ডিফারেনশিয়েটর — архитектура এক,
   উপস্থাপনা দুই।
5. **প্রথম ৬ সপ্তাহে পাবলিক সাইট + auth + wizard।** মানুষ ড্যাশবোর্ড দেখার আগেই বিশ্বাস করে;
   বিশ্বাস আসে ওয়েবসাইট ও সেটআপ অভিজ্ঞতা থেকে।

**পরবর্তী ধাপ:** [`02-ROADMAP.md`](./02-ROADMAP.md) — ধাপে ধাপে বাস্তবায়ন পরিকল্পনা।
