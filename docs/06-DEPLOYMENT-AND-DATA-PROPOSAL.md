# MDefender Route — বর্তমান সক্ষমতা ও বাস্তবায়ন প্রস্তাব

**তারিখ:** 2026-11-13 · **ধরন:** বর্তমান কোডভিত্তিক অডিট ও production পরিকল্পনা

## 1. নির্বাহী সারাংশ

প্রকল্পটি আর শুধু UI mockup নয়। React dashboard/site, FastAPI control plane,
এবং আলাদা DNS resolver—তিনটিই আছে। Local test ও build-ও আছে। তবে এটিকে এখনই
commercial বা carrier-grade firewall বলা যাবে না: production DNS IP, TLS,
multi-region failover, সত্যিকারের threat-feed ingestion, 5.24M dataset integration,
router enforcement এবং external security/load validation এখনো বাকি।

প্রস্তাব: প্রথমে **DNS filtering service** হিসেবে সীমিত pilot চালু করুন। Router-এর
DHCP/IPv6 DNS-এ resolver বসালে app install ছাড়া ঐ network-এর সাধারণ DNS query
filter হবে। “সব VPN বন্ধ”, “100% protection”, “zero latency”, বা প্রতিটি device
চেনার দাবি করবেন না। পূর্ণ bypass control-এর জন্য router/firewall integration
প্রয়োজন; সাধারণ DNS-only router-এ সেটি সম্ভব নয়।

## 2. কোডে বর্তমানে যা আছে

| অংশ | এখনকার বাস্তব সক্ষমতা | সীমা/অবস্থা |
|---|---|---|
| Public site ও dashboard | Marketing/legal pages, login/signup/recovery/2FA, network wizard, overview, filtering, activity, devices, family/schedules, engine/performance, policies, billing/settings | Frontend-এ section আছে; বাস্তব কার্যকারিতা backend endpoint-এর ওপর নির্ভরশীল। |
| Control plane | FastAPI; auth/session, networks, DNS verification, rules/categories, events, inferred devices, schedules, notifications, performance, account; Mongo ও test/dev memory store | Payment simulated; SMTP, Redis-backed rate limit, enterprise tenancy এবং production operations নেই। |
| Resolver | UDP DNS listener, DoH HTTP endpoint, `/inspect`, allow/block/rewrite, category rules, schedules, known DoH hostname block, Google/YouTube/Bing/DuckDuckGo SafeSearch rewrite | Resolver সরাসরি public TLS endpoint নয়; UDP listener-এ TCP/53 server নেই; local UDP demo এক network key ব্যবহার করে। |
| Event visibility | Resolver 1.5 সেকেন্ডে বা 50 event হলে batch করে; dashboard 5 সেকেন্ডে poll করে | কয়েক সেকেন্ডের কাছাকাছি live, instant push নয়। |
| Device attribution | DNS event-এ দেখা client IP থেকে device record অনুমান | NAT-এর পেছনে বহু device একই public IP দেখাতে পারে; reliable per-device policy নয়। |
| Threat data | Repo-তে CSV, trained-model artifact, curated runtime signatures ও pattern আছে | 5.24M CSV runtime-এ load হয় না; curated `engine/app/patterns.py` signature set-ই এখনকার static source। |
| Billing | Plan/subscription/invoice flow ও plan limits | Payment provider যুক্ত নয়; live charge নেয় না। |

Decision pipeline-এর internal decision time, upstream DNS time, client-to-edge RTT
এবং dashboard update delay আলাদা metric হিসেবে দেখাতে হবে। Local microbenchmark
network latency বা public production capacity প্রমাণ করে না।

## 3. কী block হবে, কী নিশ্চয়তা দেওয়া যাবে না

### DNS layer-এ pilot-এ দেওয়া যায়

- DNS-এ চেনা adult, betting/gambling, malware/phishing, ads/tracker বা custom
  domain block—যতক্ষণ category data ঠিক এবং policy চালু।
- Custom allow/block rules, category switches, time schedules এবং supported
  SafeSearch rewrite।
- পরিচিত কিছু encrypted-DNS provider hostname block করার policy—শুধু সেই নামটি
  DNS দিয়ে resolve হলে।
- Router-এর DNS settings সঠিকভাবে প্রয়োগ হলে একই network-এর বহু device-কে
  আলাদা app ছাড়াই DNS-স্তরে সুরক্ষা।

### DNS-only দিয়ে নিশ্চিত করা যাবে না

- VPN protocol, VPN tunnel, Tor, proxy, app traffic, URL path, page content বা
  download payload block/inspect করা।
- Hardcoded IP, alternate IPv6 DNS, browser/app DoH, encrypted client traffic,
  বা local administrator-কে bypass করা থেকে আটকানো।
- NAT-এর পেছনের প্রতিটি ফোন/ল্যাপটপ আলাদা করে শনাক্ত করা।
- “100% malware protection”, “সব VPN bypass আটকায়”, বা নির্দিষ্ট latency/uptime
  guarantee।

Known DoH endpoint-এর DNS name block করা আর VPN বন্ধ করা এক বিষয় নয়। DoH/DoT/VPN
enforcement-এর জন্য compatible router-এ outbound firewall/ACL policy, IPv4 ও IPv6
দুই পথ, এবং bypass test দরকার। সাধারণ TP-Link/Tenda/ISP router-এ এমন rule API
না থাকলে এই protection level দেওয়া যাবে না। Advanced tier-এ OpenWrt/MikroTik
connector বা managed gateway বিবেচনা করুন; endpoint agent হলে সেটি আলাদা opt-in
product হবে, “no-install” claim-এর অংশ নয়।

### বর্তমান launch-blocker

1. `engine/app/patterns.py`-এর comment dataset load-এর কথা বললেও code-এ
   `MDEFENDER_DATASET` ingestion নেই। 5.24M CSV এবং `signatures.bin` active lookup
   path-এ নেই। ফলে CSV-র coverage-কে live protection হিসেবে বলা যাবে না।
2. `SnapshotCache`-এ কোনো policy cache না থাকলে resolver query upstream-এ
   forward করে। Control plane cold-start/outage-এ filtering ছাড়া উত্তর যাওয়ার
   সম্ভাবনা আছে। Public launch-এর আগে fail-open/fail-closed behavior স্পষ্টভাবে
   বেছে, test করে, UI-তে state দেখাতে হবে।
3. Optional model artifact Python pickle হিসেবে load হয়। কেবল trusted, hash/signature
   যাচাইকৃত artifact গ্রহণ করুন; untrusted artifact কখনো load করবেন না। Production
   পথে ONNX বা অন্য non-executable model format-এ export/validation অগ্রাধিকার।
4. Resolver local HTTP DoH endpoint; public DoH-এ TLS termination, certificate
   renewal, proxy limits এবং client IP handling আলাদা করে configure/test করতে হবে।
5. README-র UDP/DoH setup-কে TCP DNS/DoT implementation ধরে নেওয়া যাবে না।
   TCP/53 ও DoT চাইলে আলাদা feature, test এবং router compatibility লাগবে।
6. বর্তমান UDP demo `MDEFENDER_NETWORK_KEY` ব্যবহার করে। Public multi-network
   service-এ tenant mapping, key protection, abuse control এবং network isolation
   যাচাই না করে port 53 internet-এ expose করবেন না।

## 4. প্রস্তাবিত request flow

```text
Device → Router DHCP/DHCPv6 DNS → nearest healthy resolver
  → tenant/network identification → in-memory last-known-good policy
  → custom rules → trusted infrastructure → category/signature/pattern
  → optional validated model → SafeSearch/known-DoH policy → response
  → async event buffer → control-plane API → MongoDB → dashboard
```

- Query path-এ MongoDB/Redis/HTTP lookup নয়। Resolver memory-তে versioned policy
  snapshot রাখবে; policy update হলে push/pub-sub বা bounded refresh-এ দ্রুত reload।
- DNS response-এর critical path থেকে event write বাদ দিন। Event buffer bounded
  হবে; drop/error counters ও alert থাকবে।
- Policy version, source, effective time এবং resolver acknowledgment dashboard-এ
  দেখান। Old snapshot serve করলে “degraded/stale policy” state দেখাতে হবে।
- Policy অনুপস্থিত হলে কী হবে সেটি operator-নির্ধারিত হবে। School/child policy-তে
  silent unfiltered fail-open গ্রহণযোগ্য নয়; availability-sensitive environment-এ
  fail behavior admin-এর কাছে স্পষ্ট হতে হবে।

## 5. বাংলাদেশে latency ও server plan

### প্রথমে যে architecture নেব

1. **Pilot:** ঢাকায় network route/peering ভালো এমন provider-এর dedicated VM বা
   bare-metal instance দিয়ে শুরু করুন। প্রাথমিক load test-এর জন্য, full dataset
   memory-তে load করার আগ পর্যন্ত, প্রতি resolver node-এ 2–4 vCPU, 4–8 GiB RAM,
   50+ GiB NVMe একটি পরীক্ষামূলক baseline হতে পারে—capacity promise নয়। দুইটি
   আলাদা failure domain/machine-এ independently reachable resolver IP রাখুন;
   একই VPS-এ দুই process redundancy নয়। Dataset integration-এর পর peak RSS ও
   cold-start মেপে size আবার ঠিক করুন। Provider-কে আগে লিখিতভাবে নিশ্চিত করুন:
   public UDP **ও TCP 53** অনুমোদিত কি না, inbound/outbound DDoS protection,
   IPv4/IPv6, bandwidth/traffic cap, routing/IX peer, abuse handling, monitoring,
   backup এবং support/SLA।
2. **Failover:** দ্বিতীয় region-এ Singapore resolver রাখুন। Primary ও secondary
   DNS দুটিই একই policy/data version পরিবেশন করবে; secondary-কে unfiltered public
   resolver বানাবেন না।
3. **Control plane:** API/database DNS query path থেকে পৃথক রাখুন। Query path-এর
   health control-plane availability-র ওপর প্রতি request-এ নির্ভর করবে না; policy
   snapshot cache ও measured stale policy strategy ব্যবহার করুন।
4. **পরবর্তী scale:** দুই/ততোধিক region-এ real traffic benchmark ও incident
   procedure প্রমাণের পর anycast বিবেচনা করুন। Anycast শুধু VPS-এ IP বসানো নয়:
   নিজস্ব/স্পনসরকৃত ASN ও routable prefix, upstream BGP, RPKI/ROA, network
   operations, DDoS plan এবং 24/7 incident response লাগে। প্রাথমিক pilot-এ managed
   DNS/anycast provider বা standard primary-secondary DNS কম ঝুঁকির।

### latency-র বাস্তব হিসাব

- User-visible DNS latency ≈ device/router থেকে resolver পর্যন্ত RTT + resolver
  processing + allowed query-তে upstream RTT। Block decision দ্রুত হলেও remote
  server-এর network RTT শূন্য করা যায় না।
- Dhaka VM মানেই সব Bangladeshi ISP থেকে 2–5 ms নয়; ISP peering, international
  routing, congestion, mobile network ও last-mile latency মাপতে হবে।
- Pilot-এর আগে ঢাকা, চট্টগ্রাম, সিলেট, রাজশাহী—কমপক্ষে ৩টি ISP/মোবাইল নেটওয়ার্কে
  IPv4/IPv6 এবং UDP/DoH আলাদা করে p50/p95/p99 মাপুন। Allowed, blocked, cache-hit,
  upstream timeout এবং failover—সব scenario রাখুন।
- Public SLO দাবি করার আগে বাস্তব resolver telemetry দরকার। App-এ “decision time”
  ও “client-observed DNS response time” গুলিয়ে ফেলবেন না।

এই পর্যায়ে নির্দিষ্ট hosting company-র নাম না দিয়ে 2–3টি Dhaka provider-এ trial
চালিয়ে route/port/DDoS/support যাচাই করাই সুপারিশ। DNS port 53 বন্ধ, UDP filter,
বা দুর্বল international/ISP peering থাকলে provider বাদ দিন।

## 6. কোন data collect, validate ও retain করবেন

| Dataset/telemetry | ব্যবহার | গ্রহণের নিয়ম |
|---|---|---|
| Malware/phishing domain feeds | পরিচিত malicious hostname | Feed-এর license/redistribution শর্ত, update time, expiry, source attribution ও confidence সংরক্ষণ। |
| Adult ও gambling domain classifications | Family/school policy category | Category-specific review, source confidence, dispute/appeal flow; automated label-কে ground truth ধরবেন না। |
| Ads/tracker list | Optional ad/tracker category | আলাদা toggle; first-party breakage/false-positive পরীক্ষা। |
| Trusted/allowlist corpus | Bank, government, education, core infrastructure | Manually governed, reviewed change, expiry/version, emergency rollback; `.gov`/`.edu` suffix-কে blanket trust না দেওয়া। |
| Bangladesh/localized corpus | বাংলা phishing, local scam, local betting mirrors ও benign BD domains | Local CERT/ISP/research partner বা permission-সহ verified reports; বাংলা script/punycode normalization; sensitive personal data নয়। |
| Benign/popularity test set | False-positive ও availability test | Licensed popularity list এবং manually curated Bangladesh banking, education, commerce, government/test domains; train set থেকে পৃথক। |
| Model evaluation set | Precision/recall/FPR/threshold নির্বাচন | Temporal holdout, class-balanced evaluation + production-like prevalence; family/category আলাদা score; false-positive review। |
| Runtime query events | Explainability, trend, incident response | শুধু প্রয়োজনীয় fields; raw DNS history সংবেদনশীল—default 7-day TTL, aggregate retention, opt-out/minimize, no sale, access audit। |

প্রতিটি feed record-এ অন্তত `domain`, `category`, `source`, `first_seen`,
`last_seen`, `expires_at`, `confidence`, `review_status` রাখুন। IDNA/punycode ও
trailing-dot normalization করুন; duplicate/dataset contamination বাদ দিন। Feed
update-কে signed/versioned snapshot হিসেবে publish, canary resolve দিয়ে validate,
তারপর staged rollout ও rollback করুন।

বর্তমান 5.24M CSV-এর claimed size/count একাই quality প্রমাণ নয়। Existing analysis
অনুযায়ী label distribution malware/phishing ও adult-এ ভারী, VPN_BYPASS-এ মাত্র
একটি row, এবং synthetic training set বাস্তব validation set নয়। তাই:

- CSV-কে এখনই “5.24M live protected domains” বলবেন না।
- Training script-কে production trainer ধরা যাবে না; reproducible seed, data
  provenance, train/test domain-level deduplication এবং independent temporal test
  যোগ করুন।
- “99.82% accuracy” বা “0% false-positive” দাবির আগে signed report-এ per-category
  precision, recall, FPR, sample size, threshold, date ও test source দিন।
- Static denylist-ই primary detection; ML score-কে প্রথমে observe-only/shadow mode-এ
  চালিয়ে false-positive budget পাসের পরই block করুন।

## 7. Implementation order ও acceptance gates

### Gate A — Data/runtime correctness

- Dataset schema/duplicates/category/source/license audit script ও reproducible
  report যোগ করা।
- Loader, normalized domain index, versioned data bundle, max memory/startup
  benchmark এবং rollback test।
- Dataset-off ও dataset-on একই decision corpus-এ যাচাই; unknown/expired feed-এ
  false claim নয়।
- ML shadow evaluation; false-positive rate-এর agreed budget না পেরোনো পর্যন্ত
  blocking বন্ধ।

### Gate B — Enforcement and correctness

- UDP, TCP DNS, DoH/TLS, IPv4, IPv6, EDNS/truncation, DNSSEC interaction ও malformed
  query test matrix।
- DHCPv4/DHCPv6/RDNSS router checklist এবং per-model verified instructions।
- Alternate DNS/DoH/VPN coverage dashboard-এ enforcement level হিসেবে দেখানো;
  supported router firewall integration-এ explicit test।
- Cold start, API outage, stale/empty snapshot, resolver failover এবং policy sync
  test; কোনো silent unfiltered fallback নয়।

### Gate C — Production operations

- Dhaka + Singapore route/latency trial, DDoS/UDP abuse protection, ACL, TLS,
  secrets manager, key rotation, backups/restore, alerting ও on-call runbook।
- Public launch-এর আগে independent security review, provider capacity test এবং
  privacy/legal review।
- Payments, SMTP এবং enterprise readiness-কে shipped capability হিসেবে দেখাবেন
  না যতক্ষণ production provider ও end-to-end reconciliation test না হয়।

প্রতি release-এ dashboard-এ resolver health, last successful policy sync, active
policy version, event delivery failures, IPv4/IPv6 status, query p95/p99, upstream
timeout, block/allow counts, false-positive reports এবং retention status রাখুন।

## 8. নিরাপদে রাখা ও সরানো ফাইল

**রাখুন:** `frontend/`, `backend/`, `engine/`, `Datasets/dataset_domains.csv`,
`Datasets/firewall_ml_model.pkl` (শুধু trusted local artifact হিসেবে), এবং
`Datasets/train_ml_model.py`/`app_signatures.json`-কে research/future integration
asset হিসেবে। Dataset ও model active resolver-এ integrated—এমন ধারণা করবেন না।

পুরোনো standalone PoC DNS/dashboard, GuardIQ HTML demo, অসমর্থিত signature cache,
দুটো অপ্রাসঙ্গিক roadmap/proposal এবং local PC DNS switch script production
architecture-এর অংশ নয়; এগুলো সরানো হয়েছে। Original source/code ইতিহাস backup
থাকলে সেখানে রয়ে যেতে পারে।
