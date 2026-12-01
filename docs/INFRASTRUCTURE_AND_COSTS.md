# Infrastructure, data and costs - the complete picture

What the platform needs to run in production, where every piece lives, how data flows from the security tools into
it, how much it stores and for how long, how reports and dashboards are built from live data, what it costs per
month on premises or in the cloud, and what the LLM costs on three model families. Written so every figure can be
traced: each number carries a tag.

| Tag | Meaning |
|---|---|
| **[M]** | **Measured** by running the platform (test estates, real PostgreSQL, real LLM). Re-runnable; the command is named. |
| **[P]** | **List price** read from the vendor: infrastructure from the AWS Price List (region us-east-1, US East (N. Virginia), USD; EC2 and Savings Plans published 2026-11-24, RDS 2026-11-27, read **2026-11-30**), checked against the organisation's AWS Pricing Calculator export of 2026-11-29; LLM prices from Azure OpenAI's and Anthropic's published prices (2026-10-18). Excludes tax, support plans and negotiated discounts. |
| **[A]** | **Assumption** - stated, with the formula, so it can be replaced by the organisation's own numbers. |

Companion documents: `HIGH_AVAILABILITY.md` (failover design and drill), `LLM_TOKENS_AND_COST.md` (token
measurement method), `CLIENT_DEPLOYMENT_GUIDE.md` (per-tool permissions and setup), `client_review/` (security review).

---

## 1. Summary for decision makers

| Question | Answer | Basis |
|---|---|---|
| What does it run on? | Two small application services (API, scheduler) and **one PostgreSQL database**. The agreed hosting is **Windows Server** (Python 3.13, the services as scheduled tasks, IIS in front: `CLIENT_DEPLOYMENT_GUIDE.md` section 1A); the same application also ships as container images. Nothing else is required. | Architecture |
| Recommended hosting | **AWS**, priced in US East (N. Virginia): two Windows Server EC2 hosts in two Availability Zones behind a load balancer, and Amazon RDS for PostgreSQL Multi-AZ. Sign-in stays with Entra ID; the Microsoft tools and the LLM endpoint are reached over HTTPS. On premises is fully supported with the same install. | Section 9, 10.1 |
| Monthly infrastructure, production HA | **≈ $482 on demand, ≈ $354 with 1-year commitments, ≈ $265 with 3-year** (the agreed Windows design with a current-generation database class, every line included; section 10.1). The organisation's AWS Pricing Calculator estimate is **$548.75** a month ($585.67 with the disks, load balancer, logs and secrets it leaves out); its database class `db.m1.large` is previous-generation, and the price list puts that line $40.15 below the export (section 10.1). Linux hosts: ≈ $437 / $309. Large SOC: ≈ $1,176 / $914. Add ≈ $30 for AWS WAF **only if** the console is reachable from the internet. | [P] section 10.1 |
| Monthly LLM cost | **$5-$26 (small / mid SOC) on gpt-4.1-mini**; $1.50-$7.50 on Claude Haiku 5.5; about $93-$100 on premium models for a mid SOC. Capped by a hard budget. | [M] tokens x [P] prices, section 11 |
| Storage | **About 5.7 KB per stored record**, all indexes and links included. A mid-size SOC needs roughly 30-60 GB for a full year. | [M] section 5 |
| Capacity | 100 concurrent analysts served at 150 requests/s with no error by four server processes on a laptop; sync of 21,691 records in 6 minutes on PostgreSQL. A real SOC's load is a fraction of this. | [M] section 6 |
| Is the tools' data copied into a data lake? | **No.** Each tool record is normalised in memory, then stored once in PostgreSQL in a common shape and linked to one host or person. Only security-relevant records are kept; the SIEM remains the log archive. | Section 4 |
| Can it go down? | No single point of failure: two hosts in two Availability Zones behind a load balancer, RDS PostgreSQL Multi-AZ with a synchronous standby and automatic failover (AWS SLA 99.95 %, against 99.5 % for a single instance), a dead scheduler's job taken over within 120 s. Each of these choices is justified with its cost in section 10.2. | [P] section 10.2, `HIGH_AVAILABILITY.md` |
| Does the AI decide anything? | No. Figures, verdicts and actions are computed in code; the model only writes narrative, and the platform works the same with it switched off. | Design rule, tested |

---

## 2. What runs

| Component | What it is | Resources it needs | Replicas in production |
|---|---|---|---|
| `soc-api` | The API and the analyst console (Python 3.13 on Windows hosts, 3.11 in the container image; FastAPI, uvicorn) | 1 vCPU / 1-2 GB per pod (1 worker process) | 2-4 (autoscaled on CPU); 3-4 on Azure, one per zone |
| `soc-scheduler` | The scheduled jobs: syncs, investigations, correlation, reports, retention, notifications | 0.25 vCPU requested / 1-2 GB (mostly waits on the tools' APIs) | 2 |
| PostgreSQL 16 | **All** state: records, cases, actions, audit chain, stored e-mails and reports | 2 vCPU / 8 GiB and 100 GB for a small-to-mid SOC (`db.m6i.large` on AWS); 4 vCPU / 16 GiB and 256 GB for a large SOC (sections 5, 10.1) | 1 primary + 1 synchronous standby in another zone (cloud) or 3-node cluster (on-prem) |
| Ingress / WAF | TLS termination; a web application firewall when the console is internet-facing | the organisation's existing gateway or an internal load balancer; a dedicated WAF only if internet-facing (section 10.2, D5) | 2+ / managed |
| Secrets store | Database URL, data-encryption key, API keys | managed service (Key Vault) or the organisation's vault | managed |
| Optional: phishing ML engine | Trained models for e-mail analysis, offline | runs inside the API image when enabled | with the API |

No message queue, cache server, search cluster or object store is required in production: durable state is in
PostgreSQL by design, which keeps the infrastructure to one stateful component to protect.

---

## 3. Every tool: where it lives and how the platform reaches it

The platform only ever **calls out** to the tools' official APIs, over HTTPS 443, with one read-only identity per
tool (writes only after a person approves an action). The one inbound path is an optional SIEM push.

| Tool | Hosted where | What the platform reads | How often | Implication for hosting the platform |
|---|---|---|---|---|
| Microsoft Entra ID | Microsoft cloud | users, risky users, risk detections, directory audits; sign-ins on investigation | every 5 min (incremental) | internet egress to `graph.microsoft.com` |
| Defender for Endpoint | Microsoft cloud | alerts, machines, vulnerabilities (TVM) | 5 min (alerts, machines) / 6 h (vulnerabilities) | `api.security.microsoft.com` |
| Defender for Office 365 | Microsoft cloud | reported messages, e-mail alerts; mail-flow look-ups | every 2 min (reports) | `graph.microsoft.com` |
| Defender for Identity | Microsoft cloud (via Graph) | alerts; logon events on investigation | 5 min | `graph.microsoft.com` |
| Microsoft Sentinel | Azure | incidents | 5 min | `management.azure.com` |
| CrowdStrike Falcon | CrowdStrike cloud | alerts, hosts, Spotlight vulnerabilities | 5 min (alerts, hosts) / 6 h (vulnerabilities) | the tenant's API host |
| Wiz | Wiz SaaS | cloud resources, vulnerabilities, issues | 6 h | Wiz API host |
| Avanan (Check Point) | Check Point cloud | its verdict on each reported e-mail | per reported e-mail (look-up) | regional gateway |
| Cisco Umbrella | Cisco cloud | DNS activity in security categories only (by default) | on investigation (look-up) | `api.umbrella.com` |
| Thinkst Canary | Thinkst cloud console | incidents, devices | 5 min | `<id>.canary.tools` |
| ServiceNow | ServiceNow SaaS | tickets, CMDB (owners) | 6 h (CMDB, with the vulnerability refresh) / on demand (tickets) | `<instance>.service-now.com` |
| Jira (alternative) | Atlassian cloud or the organisation's server | tickets | on demand | as hosted |
| Rapid7 InsightVM | **Usually on premises** (security console) | assets, findings, exceptions | 6 h | **cloud hosting needs private connectivity** (existing VPN / ExpressRoute) to reach it |
| Delinea Secret Server / Privilege Manager | **On premises or Delinea cloud** | secret audits, elevation events, account owners | on investigation | same as Rapid7 when on premises |
| Ownership CSV | A file the organisation maintains | owner, team, criticality per host | on change | mounted file |
| Ownership mapping upload | Uploaded in the console (Excel / CSV) | team, owner, environment, criticality per resource / host pattern / subscription | on upload | the platform's database |
| NIST NVD, FIRST EPSS, CISA KEV | Public internet | CVE details, exploit probability, known-exploited list | 6 h | public egress (CVE identifiers only are sent) |
| Generic SIEM push | The organisation's SIEM / SOAR | alerts pushed **into** the platform | as sent | the one inbound path, authenticated with an API key |
| LLM | Azure OpenAI or the organisation's LLM gateway | (calls out with pseudonymised evidence) | on narrative | egress to the approved endpoint only |
| Teams / Slack webhooks | SaaS | (calls out with findings above a threshold) | every minute if any | egress to the webhook hosts |

**What this means for the hosting decision:** 15 of the 20 connectors call **SaaS or public internet** services, 3 reach tools that are usually on premises (the Rapid7 console and the two Delinea products), one reads a file and one receives pushes. So in either
hosting model the data already comes from the cloud; an on-premises platform still needs outbound internet to those
APIs, and a cloud platform needs private connectivity only for the on-premises tools (Rapid7 console, Delinea when
self-hosted). Hosting on premises therefore does not keep the security data off the internet - it is born there.

---

## 4. How data flows in: is it stored in PostgreSQL and then normalised?

**It is normalised first, in memory, and stored once - already normalised - in PostgreSQL.** There is no staging
table of raw vendor data and no separate data lake.

```
 Tool API (vendor JSON, one page)
   │  connector: paging, rate limit, retries, resume point
   ▼
 Conform  - fields of the wrong type brought to the documented shape; counted and reported, never silently absorbed
   ▼
 Normalise - one common record (NormalizedRecord): kind, time, source id, deep link to the vendor console,
             the entities it mentions (host, user, IP, hash, CVE ...) with their identifiers
   ▼
 Store (PostgreSQL, one transaction per page)
   ├─ source_records   one row per tool record: tool, type, id, the normalised fields, first / last seen, deep link
   ├─ entities         one row per real host, person, indicator, alert, finding, sign-in, DNS event ...
   ├─ entity_keys      the strong identifiers that resolve a record to its entity (serial, object id, SID, UPN)
   ├─ entity_hints     weaker clues (host name, IP) scored for fuzzy matching; uncertain matches go to review
   └─ relations        links between entities: this alert -> this host -> this user -> this sign-in
   ▼
 Workflows read the linked picture: incidents, phishing cases, vulnerability findings, risk, correlation, reports
```

| Question | Answer |
|---|---|
| Is the raw vendor payload kept? | **Not by default.** The normalised fields and a deep link back to the record in the vendor's console are kept. `SOC_STORE_RAW_PAYLOADS=1` also keeps each original payload, encrypted, in the database's blob table for the raw retention period (adds about 0.9 KB per record [M]). |
| One record per tool, or merged? | Both: each tool's record is kept (`source_records`, provenance intact) **and** linked to one shared entity. A laptop seen by CrowdStrike, Defender, Rapid7 and ServiceNow is four source records and **one** asset. |
| What if the same record arrives twice? | Upserted by (tool, type, id): re-reads change nothing. Syncs re-read 30 minutes back to catch late logs, de-duplicated. |
| What if a record is malformed? | That record alone is refused with its reason; the rest of the page is stored. |
| Is everything from every tool pulled? | No. Scheduled syncs pull alerts, inventories and directory audits. High-volume activity (sign-ins, DNS, privileged-access audits, domain logons) is looked up **when an investigation needs it**, for the people and hosts involved. Umbrella DNS is limited to its security categories by default. This is what keeps storage small. |
| Where do cases, verdicts and actions live? | In the same PostgreSQL database: `cases`, `evidence`, `case_entities`, `action_requests`, `ph_submissions`, `vm_findings`, `insights`, `audit_log` (hash-chained), and `blobs` (stored e-mails and reports, encrypted). |
| Can we use an existing PostgreSQL? | Yes, PostgreSQL 14 or newer. The platform creates its own tables; nothing outside them is touched. |

### Data handling guarantees

| Guarantee | How |
|---|---|
| Nothing is lost if a sync is interrupted | Each page is committed as it is stored; the next sync resumes after the last committed page |
| Late or out-of-order logs are caught | Event streams resume from the newest time seen minus 30 minutes |
| A tool's rate limit is never exceeded | Every call goes through that tool's rate budget, shared across replicas |
| A tool outage does not stop the platform | The tool's evidence is shown as unavailable; everything else continues; feeds keep their last values |
| Two syncs never collide | One sync per stream at a time, across replicas (a database lease) |
| Data quality is visible | Each sync reports fields it had to correct, by name and count |

---

## 5. Storage: how much, for how long

### Measured cost per record [M]

Measured on PostgreSQL 16 with a messy test organisation 40 times the demo (250 people, 192 laptops, 21,683 synced
records, real-tenant disorder), encryption at rest on (`scripts/measure_scale.py --scales 40 --db postgresql://...`,
then table sizes from `pg_total_relation_size`):

| What | Size |
|---|---|
| Whole database | 144.1 MB for 21,683 records |
| **Per stored record, everything included** (source record, entity, keys, hints, relations, indexes, cases, audit) | **5.7 KB** without raw payloads, **6.6 KB** with raw payloads kept |
| Original vendor payload, encrypted (only if switched on) | 664 bytes average (424 bytes plaintext) |
| Generated report (Word) | 97 KB average |
| Reported e-mail (stored encrypted) | the e-mail's own size - typically tens of KB [A] |

The test payloads are vendor-shaped but compact; real vendor payloads are often several times larger. That affects
only the optional raw payload store, not the normalised record, which keeps a fixed set of fields.

### Growth scenarios [A]

Formula: **database size ≈ records stored per day × 5.7 KB × days retained + reported e-mails per day × average
e-mail size × 180 days**. Records per day are what scheduled syncs keep (alerts, directory audits, inventory changes,
security DNS) plus the activity pulled for investigations.

| Profile | Records stored per day [A] | Reported e-mails per day [A] (75 KB avg) | Database after 400 days | Provision |
|---|---|---|---|---|
| Small SOC (≈1,000 staff) | 2,000 | 30 | 4.6 GB records + 0.4 GB e-mail ≈ **5 GB** | 64 GiB |
| Mid-size SOC (≈5,000 staff) | 10,000 | 300 | 22.8 GB + 4.1 GB ≈ **27 GB** | 64 GiB with storage auto-grow (2.4x headroom) |
| Large SOC (≈20,000 staff) | 50,000 | 3,000 | 114 GB + 40.5 GB ≈ **155 GB** | 256 GiB |

These volumes are deliberately generous: the activity mix in the measured estate was 68 % DNS and 28 % sign-ins [M],
both pulled on investigation rather than wholesale. The real figure is visible from day one on the Integrations
screen (records per stream) and should replace the assumption after the first week.

### Retention (all configurable) [code defaults]

| Data | Kept for | Setting |
|---|---|---|
| Reported e-mails | 180 days after the case closes; **kept while the case is open (legal hold)** | `SOC_RAW_RETENTION_DAYS` |
| Original vendor payloads (if switched on) | 180 days | `SOC_RAW_RETENTION_DAYS` |
| Activity records (sign-ins, DNS, mail events, secret access, elevations) | 400 days, unless a case, evidence or finding refers to them | `SOC_EVENT_RETENTION_DAYS` |
| Access log (who called what) | 400 days | `SOC_ACCESS_LOG_RETENTION_DAYS` |
| LLM prompts and answers (pseudonymised) | 180 days, then blanked | `SOC_LLM_LOG_RETENTION_DAYS` |
| Cases, evidence, actions, findings, people and hosts | kept (they are the record of decisions) | - |
| Audit log (hash-chained) | **never deleted** by the platform | - |

A daily retention job applies these in batches; its report and audit entry say how much it removed.

### Protection and backup

| Item | How |
|---|---|
| Encryption at rest | Stored e-mails, reports and raw payloads encrypted with the organisation's key (Fernet, rotatable); the database volume encrypted by the managed database (RDS encryption at rest, chosen when the instance is created) or the storage layer (on-prem) |
| Integrity | Stored files carry a SHA-256 checked on every read; the audit log is hash-chained and verified hourly |
| Backup | PostgreSQL point-in-time recovery (AWS: RDS automated backups, free up to the provisioned storage; on-prem: base backups + continuous WAL to a second site). With the database file store, the database backup is the only backup needed |
| Key escrow | The data key held in two places; without it stored e-mails and reports cannot be decrypted |

---

## 6. Capacity and performance [M]

| Measurement | Result | Source |
|---|---|---|
| Concurrent analysts | 4 server processes served **100 analysts at 150 requests/s with no error or timeout** (laptop, SQLite); 127 requests/s on PostgreSQL. Each screen alone takes 6-50 ms. Real analysts click every few seconds, so this is several times a real SOC's load. | `scripts/load_test.py`, OPERATIONS.md |
| Sync throughput | 21,691 records from every connector in 359 s on PostgreSQL (**60 records/s**, laptop, embedded server), 0 failed; about 146 records/s on SQLite | `measure_scale.py`, today |
| Cost per record stays flat | 30.7 SQL statements per synced record at every scale | `measure_scale.py`, `test_volume.py` |
| Pipelines at 40x | vulnerability refresh 58 s, incident pipeline 45 s (mostly waiting on tools' rate budgets), intelligence refresh 34 s, overview dashboard 0.05 s, self-check 0.3 s | `measure_scale.py`, today |
| Headroom | A large SOC's 50,000 records per day [A] is 0.6 records/s on average - about 100 times below the measured sync rate | arithmetic |

---

## 7. Reports and dashboards from live data

| Surface | What it shows | How it is computed | Freshness |
|---|---|---|---|
| Console screens (Overview, Vulnerabilities, Phishing, Incidents, Approvals, Intelligence, Cloud posture ...) | KPIs, charts, cases, findings, approvals | Read directly from PostgreSQL on every page view - no copy, no separate reporting database | as current as the last sync (2-5 min for alerts and reports, 6 h for scanner data) |
| Value scorecard | 8 benefit KPIs against the organisation's baseline | computed from case, action and finding timestamps | live |
| Daily exposure report (Word) | what needs action today, changes in 24 h, team standing, ageing, coverage | the same queries as the screens | daily at the configured time |
| Weekly VM report (Word), weekly management deck (PowerPoint) | team SLA compliance, campaigns, exceptions; the week in numbers to the decisions needed | same | weekly |
| Board monthly (PowerPoint), CISO weekly, phishing monthly, compliance quarterly, post-incident | standard leadership reports, each with charts and the value scorecard | 18 data sources computed in code | scheduled or on demand |
| Reports described in words | any combination of the 18 sources, planned by the LLM from a request ("a slide pack for the CISO on phishing and supplier risk this month") | the LLM chooses sections and writes narrative; **every figure from code**, each sentence cites it | on demand |

Live-data behaviour is tested, not assumed: every screen and report is checked against the API figure-for-figure,
on four different organisations including a messy one 20 times the demo; a browser tour audits every screen at four
widths in light and dark mode; reports were rendered from the 20x estate and reviewed page by page (it caught long
host lists and a missing "more" note, both fixed). Reports render at 97 KB per Word document [M].

---

## 8. The correlation rules

Correlation finds what no single tool can see. Every rule is **deterministic code** over the linked records; it
raises an *insight* with the exact evidence it used, a severity, and recommended next steps. The LLM may describe an
insight; it never creates one. Insights are de-duplicated (one per subject; re-runs update it), run every 10 minutes,
and a dismissed insight returns only if its severity rises.

They build on the **risk profile** of each person and host: signals from every tool (phishing clicks, endpoint
alerts, risky sign-ins, privileged access, deception hits, exposure) weighted by severity and decaying by half every
7 days - except open exposures and open incidents, which do not decay. Score bands: critical ≥ 80, high ≥ 60,
medium ≥ 30, else low.

### Rules about one person or host

| # | Rule | Fires when | Severity | Why it matters / what to do |
|---|---|---|---|---|
| 1 | **Phishing led to compromise** (`phishing_compromise_chain`) | A person clicked a phishing link **and** then has an endpoint alert or an identity-risk signal (risky sign-in, identity risk, compromise found by the phishing investigation) | **critical** if both endpoint and identity follow the click; **high** if one | The classic chain - e-mail to device to account - assembled across e-mail, EDR and identity tools. Revoke sessions, reset credentials, isolate the device, purge the campaign, review mailbox rules |
| 2 | **Consent after phishing** (`consent_after_phishing`) | A person granted an application access (OAuth consent) **within 7 days after** a phishing click | high | Consent phishing gives data access without a password. Verify the application and its permissions; revoke through the approval workflow if unapproved; look for corroboration before calling it a compromise |
| 3 | **Privileged access after compromise indicators** (`privileged_after_compromise`) | An account with compromise indicators (risky sign-in, identity risk, phishing click or compromise) **then** accessed privileged credentials in the PAM vault | critical | An attacker using a compromised account to reach admin secrets. Rotate every secret accessed after the first risk signal; review privileged sessions; remove standing access temporarily |
| 4 | **Deception hit corroborated** (`deception_corroborated`) | A decoy (Canary) was touched **and** the same host or person has at least one other current signal (an alert, identity risk, a click - exposure and coverage gaps do not count) | critical | Decoys have no legitimate use; corroboration rules out noise. Treat as active intrusion: contain the source host, hunt for lateral movement in the last 72 hours |
| 5 | **Exposed host under attack** (`exposed_host_under_attack`) | A host has a significant (medium or above) endpoint alert - any endpoint alert when the host is internet-exposed - or a deception hit, **and** carries a known-exploited (KEV) or priority vulnerability | **critical** with KEV, high otherwise | Exposure-informed triage: the attack may be exploiting the open vulnerability. Raise incident priority, patch or mitigate those CVEs now |
| 6 | **Attacked host without EDR** (`attacked_host_without_edr`) | A host shows attack activity (alert, deception hit, open incident, malicious site reached) **and** has no EDR telemetry | high | A blind spot during an attack. Deploy EDR; investigate through network and identity data |
| 7 | **High fused risk** (`entity_risk_high`) | A person or host's risk is high or critical **and** comes from at least 3 different dimensions | the risk band | Many moderate signals from different tools can add up to serious risk none of them shows alone |

### Rules across the organisation

| # | Rule | Fires when | Severity | Why it matters / what to do |
|---|---|---|---|---|
| 8 | **Repeat clicker** (`repeat_clicker`) | A person clicked links in **2 or more different** phishing campaigns | medium | Targeted awareness training; stricter link protection for that person |
| 9 | **Control gap** (`control_gap`) | A domain in a security category (or confirmed malicious) was **allowed** by DNS security | high | A preventive control let a known-bad destination through. Block it (approval workflow), check the devices that resolved it, align the EDR indicators |
| 10 | **Newly known-exploited vulnerability present** (`new_kev_exposure`) | A CVE added to CISA KEV in the last 14 days (anchored to the catalogue, not the calendar) is open on any asset | **critical** if any affected asset is internet-exposed; high otherwise | Attackers are using it now. Open a remediation campaign, notify the owning teams |
| 11 | **Shared infrastructure** (`shared_infrastructure`) | One indicator (domain, IP, hash, URL) links **3 or more** people or hosts | medium | The blast radius of a campaign or attacker infrastructure. Scope every linked entity for compromise |
| 12 | **Supplier e-mail risk** (`supplier_risk`) | A supplier's e-mail shows account compromise, payment diversion, impersonation (look-alike domain) or spoofing | from the finding (critical / high / medium) | Business e-mail compromise through the supply chain. Verify by phone on a number on file, hold payments, block look-alike domains, ask the supplier to enforce DMARC |
| 13 | **Verdict quality drift** (`model_drift`) | Over the last 7 days compared with the 28 before (at least 20 analyst decisions in each), agreement with analysts fell by more than 10 points, or the verdict mix shifted (PSI > 0.2) | per finding | The platform's verdicts are diverging from analysts' decisions: review recent disagreements before trusting automation further |

Each rule has a positive and a negative test case; `test_handoff_scenarios.py` also proves them against the
scenarios in the organisation's data-types workbook.

---

## 9. On premises or cloud?

| Factor | AWS (recommended; priced in section 10) | On premises |
|---|---|---|
| Fit with existing estate | The platform needs two Windows Server hosts and one PostgreSQL database: on AWS these are standard services (EC2, RDS for PostgreSQL). Sign-in stays with Entra ID; Defender, Sentinel and the LLM endpoint are reached over HTTPS from AWS exactly as from anywhere else | Fits if the organisation runs Windows Server and PostgreSQL operations in-house |
| Where the data comes from | 15 of 20 connectors call SaaS or public services: the data is already in the vendors' clouds (Microsoft's for Entra, Defender and Sentinel) | Still pulled from the same SaaS APIs over the internet |
| High availability | RDS PostgreSQL Multi-AZ: a synchronous standby in a second Availability Zone with automatic failover, managed; two EC2 hosts in two zones behind an Application Load Balancer | 3-node PostgreSQL cluster (CloudNativePG) and 3 Kubernetes nodes, or two Windows hosts with a primary / standby PostgreSQL pair, that the organisation operates |
| Operations effort [A] | ≈ 1 person-day/month: Windows patching of two hosts (one at a time), platform updates, reviewing alerts; the database, its patching, backups and failover are managed | ≈ 3-4 person-days/month: OS and PostgreSQL upgrades, backup and restore drills, storage, hardware lifecycle |
| Time to production [A] | days: two Windows hosts installed with `deploy/windows/install.ps1` and a managed database | weeks, if servers and a PostgreSQL pair must first be built |
| Connectivity to on-prem tools | Needs a private link (Site-to-Site VPN or Direct Connect) for the Rapid7 console and self-hosted Delinea | Local |
| Cash cost | **$354-$482/month** for the agreed design, small-to-mid SOC (1-year commitments / on demand; **$265** on 3-year terms; [P], section 10.1) | Hardware or VM capacity at internal rates + people time; Windows Server licences for Windows hosts (under the organisation's agreement); everything else open source |
| Data residency | The organisation chooses the AWS region (prices here: US East, N. Virginia) | On site |

**When on premises is the better choice:** the organisation already runs a virtualisation platform and PostgreSQL with
on-call operations and spare capacity; policy forbids hosting security data in a public cloud; or the internal cost
of the capacity in section 10.3 plus the people time is below the cloud figure. **Break-even:** on premises is
cheaper in cash when *(the hosts' capacity + 1-2 TB of backup storage + 3-4 person-days a month)* costs the
organisation less than about **$354 a month** (the 1-year cloud figure). Even with the hardware free, that means
platform operations at under **$89-$118 per person-day** ($354 / 4 and $354 / 3) - so on premises is chosen for
policy or existing-platform reasons, rarely for cash.

The application is identical in both: the same Windows installer (`deploy/windows`) or the same container image.
The Kubernetes package ships `azure` and `onprem` overlays (`deploy/kubernetes`); an AWS (EKS) overlay is not
packaged. Moving later in either direction is a database restore plus the same install.

---

## 10. Infrastructure costs

### 10.1 AWS - the agreed hosting, monthly [P]

**The organisation's estimate.** The AWS Pricing Calculator estimate exported on 2026-11-29 (US East, N. Virginia)
prices the agreed design - two Windows Server hosts and a Multi-AZ PostgreSQL database:

| Calculator line | Configuration, as exported | Per month |
|---|---|---|
| Amazon EC2 | 2 x `t3.large` (2 vCPU, 8 GiB), Windows Server, shared tenancy, consistent workload, pricing strategy 1-year No Upfront, detailed monitoring off, no data transfer entered | $127.90 |
| Amazon RDS for PostgreSQL | 1 x `db.m1.large`, Multi-AZ, 100 GB General Purpose SSD (gp3), on demand, 100 % utilised | $420.85 |
| **Total** | upfront $0 | **$548.75** ($6,585.00 for 12 months) |

**Checked against AWS's price lists** (us-east-1; EC2 and Savings Plans published 2026-11-24, RDS 2026-11-27,
read 2026-11-30):

- **EC2 matches exactly.** The Compute Savings Plan rate, 1-year No Upfront, for a Windows `t3.large` is $0.0876/h:
  2 x 730 h = $127.90. On demand it is $0.1108/h ($161.77). An EC2 Instance Savings Plan or a standard reserved
  instance ($0.0798/h, $116.51) is $11.39 cheaper but ties the commitment to the t3 family in this region.
- **RDS does not.** `db.m1.large` Multi-AZ PostgreSQL lists at $0.49/h ($357.70), plus 100 GB of Multi-AZ gp3 at
  $0.23/GB-month ($23.00): **$380.70**, $40.15 less than the export. The export's summary does not show what makes up
  the difference; re-open the estimate to see it.
- **`db.m1.large` is a previous-generation class** (2 vCPU, 7.5 GiB) with no reserved pricing in the price list. A
  current class of the same size costs less: `db.m6i.large` Multi-AZ (2 vCPU, 8 GiB) $0.356/h = $259.88 on demand,
  $166.44 with a 1-year reserved instance; `db.m7g.large` (Graviton) $246.01 on demand, $189.44 reserved. Check that
  the PostgreSQL version chosen is offered on the class.
- **The export leaves out what a running deployment also needs:** the hosts' disks, a load balancer in front of the
  two hosts, logs and secrets - $36.92 a month together (the table below).

**The full estimate.** 730 hours a month; list prices, USD, excluding tax, the AWS Support plan and negotiated
discounts. **Recommended** is the agreed design with a current-generation database class; the last column is the
organisation's export with the missing lines added.

| Item | Unit price [P] | **Recommended**, on demand | **Recommended**, 1-year | **Recommended**, 3-year | Calculator export + missing lines |
|---|---|---|---|---|---|
| 2 EC2 `t3.large` Windows (2 vCPU, 8 GiB), one per Availability Zone, each running the platform (API, console, scheduler) behind IIS | $0.1108/h on demand; Compute Savings Plan No Upfront $0.0876/h (1-year), $0.0689/h (3-year); Windows licence included | $161.77 | $127.90 | $100.59 | $127.90 |
| RDS for PostgreSQL, Multi-AZ (primary + synchronous standby in another zone) | `db.m6i.large` $0.356/h; reserved $0.228/h (1-year, No Upfront), $3,760 per 3 years (All Upfront, / 36) | $259.88 | $166.44 | $104.44 | `db.m1.large` with its storage, as exported: $420.85 |
| RDS storage, 100 GB gp3, Multi-AZ | $0.23/GB-month | $23.00 | $23.00 | $23.00 | (in the line above) |
| RDS backup storage (automated backups, point-in-time restore) | free up to 100 % of the provisioned storage per region, then $0.095/GB-month | $0 | $0 | $0 | $0 |
| 2 EBS gp3 root volumes, 50 GB each [A] | $0.08/GB-month | $8.00 | $8.00 | $8.00 | $8.00 |
| Application Load Balancer, 1 LCU on average [A] | $0.0225/h + $0.008 per LCU-hour | $22.27 | $22.27 | $22.27 | $22.27 |
| CloudWatch Logs, 5 GB a month ingested and kept [A] | $0.50/GB ingested, $0.03/GB-month stored | $2.65 | $2.65 | $2.65 | $2.65 |
| Secrets Manager, 10 secrets [A] | $0.40 per secret-month (+ $0.05 per 10,000 calls) | $4.00 | $4.00 | $4.00 | $4.00 |
| **Total infrastructure** | | **$481.57** | **$354.26** | **$264.95** | **$585.67** |
| *Optional:* AWS WAF on the load balancer - only if the console is internet-facing | $5 per web ACL-month + $1 per rule-month + $0.60 per million requests | +$29.71 (5 rules, 32.85 M requests [A]) | +$29.71 | +$29.71 | +$29.71 |

Twelve months: **$4,251.12** with 1-year commitments, against $7,028.04 for the export with the missing lines. The
3-year database reservation is paid up front ($3,760); every other commitment above is No Upfront.

Not included: tax, the AWS Support plan, private connectivity to on-premises tools (VPN or Direct Connect, usually
already in place), and data transfer (API traffic is small: even 50,000 records a day at 5 KB each is about 250 MB a
day [A]; traffic between the hosts and the database crosses zones and is billed per GB, not priced here). The Windows
Server licence is included in the host prices: it is $0.0276/h per `t3.large` against Linux, **$40.30 a month for
the two hosts**, on demand and with the Savings Plan alike.

**CPU credits.** T3 instances run in *unlimited* mode by default: if a host's CPU averaged over 24 hours stays above
its baseline, the surplus is billed at **$0.096 per vCPU-hour on Windows** (AWS). Both hosts busy all month would add
$280.32, so watch the `CPUSurplusCreditsCharged` metric in the first month. If surplus appears, `m6i.large` Windows
has no credit model: $0.188/h on demand, $0.16253/h on a 1-year Compute Savings Plan ($118.65 a month per host).

**Lowering the bill.** These are list prices, not fixed prices. With the same high-availability design:

| Lever | Recommended, per month | How |
|---|---|---|
| On demand (the table above) | $481.57 | - |
| 1-year commitments | $354.26 | Compute Savings Plan for the hosts, reserved instance for the database |
| 3-year commitments | **$264.95** | the same for 3 years; the database reservation paid up front |
| `db.m7g.large` instead of `db.m6i.large` | $13.87 less on demand, $23.00 more reserved 1-year | only worth it without a reservation |
| The organisation's AWS agreement | lower again | private pricing / enterprise discounts apply on top of list price; not known here |
| Right-size after measuring | depends | sizes here carry the mid profile with margin; `load_test.py` and `measure_scale.py` against the real environment (section 14) |

Savings that **reduce availability** (acceptable for a pilot, not for production): a Single-AZ database (-$141.44
on demand, -$94.72 with 1-year reservations), one host instead of two (-$80.88 on demand, -$63.95 with the Savings
Plan, and the load balancer is then optional) - section 10.2 says what each one costs in resilience. The pilot
configuration without redundancy is $194.50 (section 10.1a).

**Where the money goes (recommended, on demand):** the database with its standby and storage 58.7 %, the two hosts
33.6 %, everything else 7.7 %.

**Sizing basis - why this size is enough:**

| Component | Load it must carry | Measured capacity | Margin |
|---|---|---|---|
| The platform on each of the 2 hosts (2 vCPU, 8 GiB) | A mid-size SOC with 25 analysts on screen at once, each page view making about 5 API calls every 10 s [A]: **≈ 12.5 requests/s** | One worker process saturates at **43 requests/s** [M] (`OPERATIONS.md`); four served 100 analysts at 150 requests/s with no error [M] | One host carries the assumed load 3 times over; two run for availability, and a zone loss leaves one |
| Scheduler (built into the platform process on each host) | Syncs every 2-5 minutes, pipelines every 10 minutes | At 40x the demo, the incident pipeline took 45 s and was mostly waiting on the tools' rate budgets [M] | CPU is not the limit; the vendors' rate limits are |
| Database `db.m6i.large`, 2 vCPU / 8 GiB, 100 GB | 10,000 records a day [A] = **0.12 records/s**; **27 GB** after 400 days | 60 records/s synced into PostgreSQL on a laptop [M] | Writes about 500x; storage 3.7x |
| Large SOC | 50,000 records a day (0.6/s), 155 GB after 400 days [A] | same | `db.m6i.xlarge`, 256 GB and 4-vCPU hosts (10.1a) |

**Not yet measured:** the provisioned hosts and database themselves. Before go-live, run `scripts/load_test.py` and
`scripts/measure_scale.py --db <the RDS endpoint>` against the provisioned environment; moving to the large size is
an instance-class change (schedule it in a maintenance window).

### 10.1a Other sizes on AWS [P]

Same unit prices as 10.1; every line of 10.1 is included.

| Configuration | What changes against 10.1 | On demand | 1-year | 3-year |
|---|---|---|---|---|
| **Recommended** (10.1) | - | **$481.57** | **$354.26** | **$264.95** |
| Linux hosts, the same design | 2 x `t3.large` Linux ($0.0832/h; Savings Plan $0.06 / $0.0413), root volumes 2 x 20 GB ($3.20), the container images in ECR (2 GB, $0.20): each host runs the API and scheduler services of `deploy/docker-compose.yml` (not its `postgres` service) pointed at RDS | $436.67 | $309.36 | $220.06 |
| Large SOC | 2 x `m6i.xlarge` Windows (4 vCPU, 16 GiB; $0.376/h, Savings Plan $0.32506 / $0.28137), `db.m6i.xlarge` Multi-AZ ($0.712/h; reserved $0.456/h, $7,520 per 3 years), 256 GB ($58.88), 2 LCU ($28.11), 15 GB of logs ($7.95) | $1,175.66 | $914.41 | $726.63 |
| Pilot, no redundancy: one Windows host with PostgreSQL on it (`setup_postgres.ps1`) | 1 x `t3.xlarge` Windows (4 vCPU, 16 GiB; $0.24/h, Savings Plan $0.1936 / $0.1562), a 50 GB root and a 128 GB data volume ($14.24), 2 GB of logs ($1.06), secrets ($4.00); no load balancer, no managed database | $194.50 | $160.63 | $133.33 |

The pilot has no failover: a host or zone failure stops the platform until it is restored from backup
(`backup.ps1` dumps nightly; `HIGH_AVAILABILITY.md` section 3.4). **Kubernetes on EKS** is not packaged (section 9):
the cluster alone is $0.10/h ($73.00 a month) before nodes, for autoscaling and rolling deploys a small SOC does not
need. None of these sizes has been measured with the platform: run `scripts/load_test.py` and
`scripts/measure_scale.py` against the provisioned hosts, as for every size in this section.

### 10.2 Every availability decision, justified

All of the platform's state - records, cases, approvals, the audit chain, stored e-mails and reports - is in
PostgreSQL, and the hosts hold none (`SOC_BLOB_STORE=database`, the Windows launcher's default). So the design rule is
simple: **the database must survive a zone, and every other component must have a second copy in another zone.**
AWS's SLAs translate into allowed downtime as follows (730-hour month, 8,760-hour year):

| Availability | Downtime allowed per month | per year |
|---|---|---|
| 99.5 % | 3.7 h | 43.8 h |
| 99.95 % | 21.9 min | 4.4 h |
| 99.99 % | 4.4 min | 52.6 min |

An SLA is AWS's financially backed commitment (service credits), not a guarantee; the failover drill in
`HIGH_AVAILABILITY.md` section 7 measures what the platform actually does.

| # | Decision | Extra cost per month [P] | What it protects against | Evidence | What happens without it |
|---|---|---|---|---|---|
| **D1** | **RDS PostgreSQL Multi-AZ** (a synchronous standby in another Availability Zone) | **+$141.44** on demand (standby compute $129.94 + storage $11.50); +$94.72 with 1-year reservations | Loss of the database instance, its host or its whole Availability Zone | AWS: the primary is "synchronously replicated across Availability Zones to a standby replica", with automatic failover; the RDS SLA's top tier is **99.95 %** for Multi-AZ against **99.5 %** for a single instance. Commits wait for the standby, so a committed case or approval is not lost. The platform rides through the switch: connections are checked before use and replaced, requests answer 503 + Retry-After, readiness takes a host out of the load balancer until the database answers (`HIGH_AVAILABILITY.md` section 2) | A failed instance or zone means a point-in-time restore to a new instance. Since every screen, job and approval needs the database, this is the one component whose loss stops everything |
| | *Alternative:* Multi-AZ DB **cluster** (two readable standbys) | more: storage $0.345/GB-month and a third instance (not priced here) | the same, with faster failover | AWS: "Failover times are typically under 35 seconds" | Worth it only if the measured failover of D1 (drill) is too slow |
| **D2** | **Two hosts, one per Availability Zone** | **+$80.88** for the second host on demand; +$63.95 on the 1-year Savings Plan | Loss of a host or a zone; Windows patching (one host at a time) | AWS EC2 SLA: **99.99 %** for instances in two or more zones, **99.5 %** for a single instance. A dead host's scheduled jobs are taken over within one 120 s lease (`test_high_availability.py`) | One host is a single point of failure: each patch reboot and each host failure is an outage until it returns |
| **D3** | **Application Load Balancer** across the two hosts | **+$22.27** | Analysts sent to a failed host | Target-group health checks on `/health/ready` take a failed host out of rotation and return it when it answers (interval and thresholds are set on the target group) | DNS points at one host; a failure needs a manual switch |
| **D4** | **Both services on each host** (API and scheduler in one platform process) | **$0** | A process crash, a host or zone loss, a deploy | The launcher restarts a crashed process after 5 s (`test_windows_deployment.py`); jobs are leased, so two schedulers never run the same job and a dead one's job is taken over (`test_high_availability.py`); a deploy updates one host at a time | With the scheduler on one host only, its loss stops every sync and pipeline until it returns |
| **D5** | **AWS WAF only if the console is internet-facing** | **$0** if internal; **+$29.71** if internet-facing (web ACL, 5 rules, 32.85 M requests a month at the assumed 12.5 requests/s [A]) | Internet-scale scanning and web attacks: managed rule sets, a rate limit at the edge shared by both hosts | Analysts are the organisation's own staff, signing in with Entra ID. The platform itself already requires authentication on every route and enforces a 30 MB body cap, a per-process rate limit (20 requests/s, burst 120), strict content-security policy and security headers, and it is attacked by 24 automated penetration tests on every test run (`SECURITY.md`, `test_pentest.py`) | **Internet-facing: the WAF is mandatory** - do not expose the console without it. Reachable only from the corporate network, VPN or private link: an internal load balancer is enough, and the rate limit applies per host |
| **D6** | **Backups copied to a second region** | backup storage there at $0.095/GB-month (a mid-size SOC's 27 GB: $2.57) plus cross-region transfer (not priced here) | Loss of the whole region | AWS: copying a DB snapshot to another Region adds backup storage in the destination Region; restore there and install the two hosts again | A region loss loses the database. Most source data stays in the security tools and can be synced again; cases, decisions and the audit chain cannot |

**What HA does not cover:** a mistaken deletion or bad data is copied to the standby at once (replication is
synchronous). That is what point-in-time restore from the automated backups is for (free within the provisioned
storage), plus the platform's own protections: the audit log is append-only and hash-chained, and cases and decisions
are never deleted by the platform.

**Replacing a failed host:** keep an image (AMI) of an installed host, or reinstall with `deploy/windows/install.ps1`
(the real install is tested by `test_windows_deployment.py`); the surviving host serves meanwhile.

### 10.3 On premises - what to provision

| Purpose | Quantity | Each | Notes |
|---|---|---|---|
| Kubernetes worker nodes (API, scheduler, pooler, ingress) | 3 | 4 vCPU, 16 GB RAM, 100 GB disk | on 3 different hosts; they also run the pooler and ingress. On an existing cluster the platform itself needs about 4 vCPU of requests (section 2) |
| PostgreSQL nodes (CloudNativePG: primary, synchronous replica, async replica) | 3 | 2 vCPU, 8 GB RAM, 64-128 GB SSD (small-to-mid SOC); 4 vCPU, 16 GB, 256 GB (large) | on 3 different hosts - the same sizing basis as section 10.1 |
| Kubernetes control plane | 3 | 2 vCPU, 8 GB | if no cluster exists yet |
| Backup object store (MinIO or existing S3-compatible storage) at a second location | 1 | 1-2 TB | base backups + WAL for point-in-time recovery |
| Load-balancer pair / ingress | existing | - | TLS and the shared rate limit |

**Software licences:** for Windows hosts, Windows Server licences under the organisation's agreement (not priced here);
otherwise none required. Kubernetes, PostgreSQL, CloudNativePG, PgBouncer, ingress-nginx and MinIO are
open source (MinIO is AGPL-3.0; internal use is fine, or use existing S3-compatible storage). Optional commercial
support (an OpenShift or Tanzu subscription, PostgreSQL vendor support) at the organisation's choice.

**Monthly cost formula [A]:** 9 VMs (or 6 if a cluster exists) × the internal monthly VM rate + 1-2 TB backup storage
× the internal storage rate + 3-4 person-days of platform operations × the internal day rate.

**Indicative monthly cost on dedicated hardware [A]** - for comparison with section 10.1; replace every line with the
organisation's own quote and internal rates. The 9 VMs run on three physical servers, one per failure domain (losing a
server loses one VM of each kind, which the design tolerates), so each server carries about 8 vCPU, 32 GB and 500 GB:

| Item | Assumption | Per month |
|---|---|---|
| 3 servers: 8 cores, 64 GB RAM, 2 x 960 GB SSD (mirrored) | $4,000-6,000 each, written off over 5 years [A]; vendor list prices vary widely with configuration - an entry 1U model (for example the Dell PowerEdge R360: one Xeon E-2400, up to 8 cores) fits | $200-300 |
| Backup NAS at a second site, 2 TB | about $1,500, 5 years [A] | $25 |
| Power and cooling | about 0.4 kW of equipment, 0.6 kW with cooling (PUE 1.5), 730 h, at $0.10-0.18 per kWh [A] | $45-80 |
| Hardware support | about 10 % of the hardware price a year [A] | $100-150 |
| Platform operations | 3-4 person-days a month at $150-300 a day [A] | $450-1,200 |
| Software licences | none for the open-source stack; Windows Server licences when the hosts run Windows (under the organisation's agreement, not priced) | $0 + Windows Server |
| **Total** | | **≈ $820-1,760** |

People are half to two-thirds of the total. On an **existing** virtualisation or Kubernetes platform with spare
capacity the server, backup, power and support lines largely disappear (the VMs come from existing capacity at the
internal charge-back rate) and the extra operations effort is about 1-2 person-days a month: that is the only case in
which on premises is cheaper in cash than AWS's 1-year price (section 9).

---

## 11. LLM costs - three model families

The LLM is optional; it writes narrative only. Token use per item is **measured** with the real model through the
platform's own call log on three different organisations (`scripts/measure_llm_usage.py`; method and full tables in
`LLM_TOKENS_AND_COST.md`). Tokens per item barely move as the organisation grows; cost grows with **items processed**.

### Measured tokens per item [M]

| Item | Tier | Input tokens | Output tokens |
|---|---|---|---|
| Incident summary | large | 1,198 | 911 |
| Phishing explanation (reports not auto-closed) | small | 504 | 682 |
| Correlated-finding narrative | small | 411 | 430 |
| Situation brief (when its facts change) | large | 2,006 | 598 |
| Analyst question (planner + answer) | small + large | 344 + 891 | 42 + 228 |
| Deep analysis (on request, cached) | large | 3,008 | 1,819 |
| Report section | large | 383 | 308 |

### Volume profiles [A] (per day)

| Profile | Reported e-mails (70 % auto-close) | Incidents | Changed findings | Brief updates | Questions | Deep analyses | Report sections |
|---|---|---|---|---|---|---|---|
| Small SOC | 30 | 15 | 25 | 30 | 40 | 3 | 12 |
| Mid-size SOC | 300 | 80 | 150 | 60 | 250 | 20 | 60 |
| Large SOC | 3,000 | 500 | 800 | 96 | 1,500 | 100 | 240 |

### Monthly cost by model [M] tokens × [P] prices

Prices per million tokens (input / output): gpt-4.1-mini $0.40 / $1.60, gpt-4.1-nano $0.10 / $0.40, gpt-4.1 $2.00 /
$8.00 (Azure OpenAI, global deployment); Claude Haiku 5.5 $0.10 / $0.50, Claude Sonnet 5.5 $2.00 / $10.00 (Anthropic).

| Option | Small SOC (6.7 M tokens) | Mid-size SOC (32 M) | Large SOC (179 M) |
|---|---|---|---|
| **A. gpt-4.1-mini, both tiers** (measured configuration) | **$5.16** | **$25.72** | **$148.14** |
| B. gpt-4.1-nano for small tasks + gpt-4.1-mini for large | $4.23 | $19.07 | $99.71 |
| C. gpt-4.1-mini small + gpt-4.1 large (premium reasoning) | $20.85 | $93.14 | $482.40 |
| D. Claude Haiku 5.5, both tiers | $1.49 | $7.50 | $43.43 |
| E. Claude Haiku 5.5 small + Claude Sonnet 5.5 large (premium) | $22.97 | $100.14 | $503.67 |

How to read it:
- **The default option costs less than one month of one of the two hosts** ($25.72 against $63.95, a `t3.large` Windows host on a 1-year Savings Plan, for a mid SOC); the premium options cost more than one host. The LLM is a small share of the total (section 12).
- Token counts were measured on the OpenAI tokenizer; Claude counts tokens differently, so options D and E should be
  re-measured with `measure_llm_usage.py` against that model before relying on them (expect the same order of magnitude).
- **Quality is checked, not assumed:** the AI usage screen shows, per feature, how often answers were usable and how
  many statements the evidence guardrail removed, and advises a smaller or larger model by name (*try gpt-4.1-mini*,
  *use gpt-4.1*) from those figures; the model is chosen per feature on that screen.
- Batch APIs (50 % cheaper at both Azure and Anthropic) could carry the scheduled reports; not used today.
- **The organisation's own LLM gateway** can be used instead (CLIENT_DEPLOYMENT_GUIDE.md section 5); the token counts
  above stay valid, priced at its internal rates.

### Spending controls (built in)

| Control | Default |
|---|---|
| Monthly platform budget (hard cap; finding raised at 80 % and 100 %) | 50 M tokens - fits a small or mid SOC with headroom; set 250-300 M for a large SOC |
| Daily cap | a tenth of the month |
| Per-person limits (questions, deep analyses, reports) | 100,000 tokens/hour, 400,000/day |
| Over any limit | nothing fails: the platform's own cited text is used and the reason is shown |

---

## 12. Total monthly cost

| Scenario | Infrastructure (AWS) | LLM (option A, gpt-4.1-mini) | LLM (option D, Claude Haiku 5.5) | **Total (option A)** |
|---|---|---|---|---|
| Pilot, one Windows host with PostgreSQL on it (no HA), on demand | $195 | $5 | $1.50 | **≈ $200** |
| **Recommended**, small SOC, on demand | $482 | $5 | $1.50 | **≈ $487** |
| **Recommended**, small SOC, 1-year commitments | $354 | $5 | $1.50 | **≈ $359** |
| **Recommended**, small SOC, 3-year commitments | $265 | $5 | $1.50 | **≈ $270** |
| **Recommended**, mid-size SOC, on demand | $482 | $26 | $7.50 | **≈ $507** |
| **Recommended**, mid-size SOC, 1-year commitments | $354 | $26 | $7.50 | **≈ $380** |
| The organisation's calculator export + the lines it leaves out | $586 | $5 | $1.50 | **≈ $591** |
| Linux hosts, small SOC, on demand | $437 | $5 | $1.50 | **≈ $442** |
| Linux hosts, small SOC, 1-year commitments | $309 | $5 | $1.50 | **≈ $315** |
| Large SOC, on demand | $1,176 | $148 | $43 | **≈ $1,324** |
| Large SOC, 1-year commitments | $914 | $148 | $43 | **≈ $1,063** |
| Any of the above, console internet-facing | + ≈ $30 AWS WAF (large: + ≈ $49) | - | - | - |
| On premises | internal capacity and people time (section 10.3) | same LLM figures | same | - |

The security tools' own licences are unchanged; the platform adds no per-user or per-device fee in this estimate.

---

## 13. Questions stakeholders are likely to ask

**Is the data from all tools stored in a PostgreSQL table and then normalised?**
Normalised first, then stored once in PostgreSQL in a common shape, linked to one host or person (section 4). There
is no raw staging area and no data lake; raw payloads are kept only if switched on.

**Why PostgreSQL and not a SIEM or a data lake?**
The platform keeps what investigations need - alerts, inventories, findings, the activity of investigated people and
hosts, and its own decisions - not every log line. That is gigabytes, not terabytes (section 5), which PostgreSQL
handles with managed high availability. The SIEM stays the log archive.

**Will it cope with our volume?**
Measured: 60 records/s sync on PostgreSQL on a laptop, 100 concurrent analysts without error, flat cost per record as
volume grows (section 6). A large SOC's assumed 50,000 records a day is 0.6 records/s. The real rate is visible on
the Integrations screen in the first week.

**What does it cost if usage doubles?**
Infrastructure: nothing until the two hosts run out (+$80.88/month per extra `t3.large` Windows host on demand,
$63.95 on a 1-year Savings Plan [P]); doubling the database to `db.m6i.xlarge` Multi-AZ adds $259.88 ($166.44
reserved 1-year) [P]. LLM:
linear in items processed, capped by the budget (section 11). Storage: +5.7 KB per extra record [M].

**What if AWS has an outage?**
A host or a zone: nothing committed is lost, the load balancer sends analysts to the other host, the database
fails over automatically. A region: restore in a second region from the copied backups (decision D6) and install the
two hosts there.

**Does anything we own leave our environment?**
CVE identifiers to NVD; pseudonymised evidence to the approved LLM endpoint. Nothing else.

**What if the LLM is off, down or over budget?**
Figures, verdicts and actions are identical; narrative falls back to the platform's own cited text.

**How long do we keep data, and can we delete it?**
Section 5 retention table; every period is a setting. Open cases are on legal hold. The audit log is never deleted.

**Why not cheaper hosting, for example one VM?**
The single-host Compose deployment costs a fraction (one VM) and is right for a demo - but it is a single point of
failure. The pilot configuration ($195, one Windows host with PostgreSQL on it) drops the second host, the load
balancer and the managed standby: it saves $287 a month on demand and accepts that a host failure or a zone outage
stops the platform until it is restored. Section 10.2 lists
each availability decision with its price and what is lost without it.

**Why not bigger, to be safe?**
Capacity is not availability. The recommended size carries the assumed mid-size load with a measured margin
(section 10.1, sizing basis); a larger database or host size is an instance-class change when the measurements call for it.
The first estimate of this document priced the large configuration as the default.

**How do we know the dashboards will be right on live data?**
They read the same database the workflows write, with no copy in between; the figures are cross-checked screen
against API by an automated browser tour; and the platform has been run on four differently shaped organisations,
including one 20 times the demo with real-tenant disorder. What has not been done yet is running against the
organisation's real tenants: the go-live plan starts with a *record* stage that captures real responses (identities
removed) and replays them through the test suite, then read-only and shadow mode (CLIENT_DEPLOYMENT_GUIDE.md).

---

## 14. Assumptions to replace with the organisation's numbers

| Assumption | Used in | How to measure it |
|---|---|---|
| Records stored per day (2,000 / 10,000 / 50,000) | storage, egress | Integrations screen after the first week (records per stream) |
| Reported e-mails per day and average size | storage, LLM | Phishing screen; mail gateway statistics |
| Daily volumes of incidents, questions, reports | LLM cost | AI usage screen (calls per feature, 30 days) |
| CloudWatch Logs ingestion (5 / 15 GB) and load-balancer capacity units (1 / 2 LCU) | cloud cost | CloudWatch's `IncomingBytes` and the load balancer's `ConsumedLCUs` metrics after a week |
| The hosts stay within their T3 CPU baseline | cloud cost (surplus credits) | the `CPUSurplusCreditsCharged` metric in the first month |
| Concurrent analysts and calls per page (25 analysts, ≈12.5 requests/s) | host sizing, WAF requests | `scripts/load_test.py` against the provisioned environment before go-live |
| The 2-vCore database carries the mid-size load | database size | `scripts/measure_scale.py --db <server>` and the load test before go-live |
| Whether the console is reachable from the internet | the WAF line (D5) | the organisation's access design |
| Operations effort (1 vs 3-4 person-days/month) | hosting decision | the organisation's platform team |
| On-premises hardware, power, support and day rates (section 10.3) | on-premises cost | the organisation's hardware quote and internal rates |
| Real vendor payload size (only if raw payloads are kept) | storage | `SOC_STORE_RAW_PAYLOADS=1` in the record stage, then the `blobs` table size |
| Claude token counts | options D, E | `scripts/measure_llm_usage.py` against the chosen model |

## 15. Sources

- The organisation's AWS Pricing Calculator estimate, exported 2026-11-29 (US East, N. Virginia): Amazon EC2 2 x
  `t3.large` Windows, 1-year No Upfront, $127.90; Amazon RDS for PostgreSQL `db.m1.large` Multi-AZ, 100 GB gp3,
  $420.85; total $548.75 a month, $6,585.00 for 12 months.
- AWS Price List bulk API, `https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/<service>/current/us-east-1/index.json`,
  read 2026-11-30: AmazonEC2 (published 2026-11-24: `t3.medium` / `t3.large` / `t3.xlarge`, `m6i.large` /
  `m6i.xlarge`, `m7i.large` / `m7i.xlarge`, Windows and Linux, on demand and reserved; EBS gp3), AmazonRDS
  (published 2026-11-27: PostgreSQL `db.m1.large`, `db.m5.large`, `db.m6i.large` / `xlarge`, `db.m7g.large` /
  `xlarge`, `db.m6g.large`, `db.t4g.medium` / `large`, Single-AZ and Multi-AZ, on demand and reserved; gp3 storage;
  backup storage), AWSELB, AmazonCloudWatch, AWSSecretsManager, AmazonECR, AmazonEKS, awswaf; and the Compute
  Savings Plans rates, `https://pricing.us-east-1.amazonaws.com/savingsPlan/v1.0/aws/AWSComputeSavingsPlan/current/region_index.json`
  (us-east-1, published 2026-11-24). Monthly figures: hourly price x 730 hours, rounded to the cent per line.
- AWS documentation, read 2026-11-30: RDS Multi-AZ DB instances (synchronous replication to the standby),
  `https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Concepts.MultiAZSingleStandby.html`; Multi-AZ DB cluster
  failover ("typically under 35 seconds"), `https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/multi-az-db-clusters-concepts.html`;
  RDS SLA (Multi-AZ 99.95 %, single instance 99.5 %), `https://aws.amazon.com/rds/sla/`; EC2 SLA (99.99 % across two
  or more Availability Zones, 99.5 % per instance), `https://aws.amazon.com/compute/sla/`; automated backups (free
  backup storage equal to the provisioned storage per region; snapshot copies to another Region),
  `https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_WorkingWithAutomatedBackups.html`; T3 unlimited mode
  (the default; surplus at $0.096 per vCPU-hour on Windows),
  `https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/burstable-performance-instances-unlimited-mode-concepts.html`.
- Azure Retail Prices API, `https://prices.azure.com/api/retail/prices`, queried 2026-10-18: Foundry Models (Azure
  OpenAI) gpt-4.1, gpt-4.1-mini, gpt-4.1-nano, global deployment meters in `eastus2` (section 11's LLM prices).
- Anthropic API pricing, `https://platform.claude.com/docs/en/about-claude/pricing`, read 2026-10-18: Claude Haiku 5.5,
  Claude Sonnet 5.5; Batch API 50 % discount.
- Measurements in this repository: `scripts/measure_scale.py` (40x estate on PostgreSQL 16, 2026-10-18),
  `scripts/load_test.py` and `scripts/measure_llm_usage.py` (results in `OPERATIONS.md` and `LLM_TOKENS_AND_COST.md`),
  PostgreSQL table sizes via `pg_total_relation_size`.
