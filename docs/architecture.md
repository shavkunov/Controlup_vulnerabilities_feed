# Architecture: Vulnerability News

## 1. General architecture

![General architecture](diagrams/01-architecture.svg)

- ① The job searches the sources, ② posts go to the AI workflow, ③ which calls the model.
- ④ Every fact is confirmed at the verification sources, ⑤ the story is saved.
- ⑥ The admin opens the page, ⑦ the API reads stories and counts exposed devices.

### Decisions

- **Bluesky: the fastest and widest source.** In one month it was first on 163 of 190 CVEs and the only source for
  132; its median post came about an hour after NVD. Open search, no key.
- **The Hacker News: an edited security news site.** Articles by editors, not individual posts, so a second kind of
  source next to Bluesky. Open RSS, no key. In one month it found no CVE that Bluesky missed.
- **Dropped**: X (paid API), Reddit (blocks scripts), Mastodon (needs a token, or mostly bots), Hacker News and
  SecurityWeek (later than Bluesky, nothing new) ([sources.md](evidence/sources.md)).
- **One mention from any source is enough to check a CVE**: whether it is news is decided by NVD, CISA KEV and
  EPSS, not by how many people post about it.
- **Links from posts are untrusted**: a link from a post is read only if it is on the vendor's site that NVD or
  CISA names for this CVE.
- **LangChain, so the provider and the model are easy to swap**: the AI steps do not depend on OpenAI, which keeps
  the project easy to extend. The provider is set in one file (`llm.ts`), the model by `OPENAI_MODEL`.

## 2. News lifecycle

![News lifecycle](diagrams/02-pipeline.svg)

### Decisions

What is newsworthy:

- **Exploitation decides first, CVSS last**, as CISA and FIRST advise: CVSS rates harm, not whether anyone attacks.
  A CVE of any score enters if it is exploited (KEV, SSVC `active`), has a public exploit, or has EPSS 0.1+.
- **EPSS 0.1+ catches exploitation before KEV lists it.** FIRST sets no official cut-off; 0.1 is the usual starting
  point ([EPSS thresholds](https://riskbasedprioritization.github.io/epss/EPSS_Thresholds)).
- **CVSS 9.0+ alone still admits a CVE**: the brief asks for a Critical badge and filter, and critical news breaks
  before any exploitation data.
- **Fresh = published or added to KEV in the last 30 days**: the widest time window the brief asks for. KEV counts
  too, because an old CVE that starts being exploited is new news.

How the AI is used:

- **A fixed workflow, no agent** (classify, resolve, verify, write): every step is predictable and code checks each
  answer.
- **A CVE id counts only if it is in the post**: the model cannot invent one.
- **The model picks only among NVD/CISA records**; if unsure, the story waits as `pending_verification`.
- **Claims are checked against sources**: the verifier must quote the vendor document, and code checks the quote is
  really there.
- **Claims are kept apart from facts**: the page shows only facts from primary sources.
- **The writer only rewrites NVD/CISA text**: if it adds a version, id or date not in the facts, the page shows the
  source wording instead.

## 3. Search, deduplication and ranking

![Search, deduplication and ranking](diagrams/03-search-dedup-rank.svg)

### Decisions

Search:

- **Every query includes "CVE"**: a post without a CVE id cannot be checked against NVD.
- **The customer's top products are search terms**: generic keywords miss most CVEs that matter here.

Stories and updates:

- **One story = one CVE**, so the same flaw never appears twice. An article about several CVEs becomes several stories.
- **A story's time is its latest event** (publication, KEV listing, a new exploit, a fix, a CVSS change), so an
  updated CVE returns to the top and reads as an update. New posts alone do not move it.
- **Zero-day = listed in KEV within a day of NVD publishing it.** "Exploited with no fix" does not work: NVD adds
  patch tags late.
- **Code decides what is new, not the model**: each change at the source is stored once, so a re-run adds nothing.
- **An update is news only if NVD's change history lists it.** Other differences come from our parser and are fixed
  silently.
- **A new CVSS score is news**: it changes how urgent the story is.

Feed order and grouping:

- **"Affects you first" by default**: the customer sees what hits their devices before the rest. Newest first inside
  each group.
- **"Newest first"** is one click away: the plain timeline the brief asks for.
- **One card per product and fix release**: one patch closes them all, so it is one action for the customer. The
  riskiest CVE leads the card.
- **Each CVE keeps its NVD link and its own page** inside the group.

Terms:

- **CVE** (Common Vulnerabilities and Exposures): the public id of one vulnerability, e.g. CVE-2026-1234.
- **NVD** (National Vulnerability Database, run by NIST): the official record of each CVE: severity, affected
  versions, fixes.
- **CISA KEV** (Known Exploited Vulnerabilities catalog of CISA, the US cyber agency): CVEs attackers already
  use.
- **PoC** (proof of concept): public code that shows the vulnerability can be exploited.
- **Zero-day**: a vulnerability exploited before or right at its disclosure.

## 4. Extensibility

![Extensibility](diagrams/04-extensibility.svg)

## 5. Page and exposure

The feed, sorted "Affects you first" (stored data, 5 Dec):

![Feed](evidence/screens/5-feed.png)

An opened card: facts with their sources, exposure and the first action:

![Opened card](evidence/screens/5-card.png)

### Decisions

Card:

- **A closed card shows the minimum** (CVSS, headline, badges, "Affects you") so the feed can be scanned; a click
  opens facts with links, exposure and the first action.
- **The fix is what NVD lists**: fixed version, else "patch available", else the vendor advisory. We do not guess.
- **The headline names the component** (ANGLE, the JavaScript engine): otherwise all flaws of one Chrome release
  read the same.

Filters and counts:

- **Filters combine with AND, on the server**, so paging and counts stay correct.
- **"N sources" counts outlets, not articles**: ten articles from one site are one source.

Exposure:

- **From the scanner's findings, not version matching**: NVD's fixed versions often disagree with what the scanner
  sees on the device.
- **Stale data is never "not exposed"**: stale and vulnerable is exposed, stale and clean is "unknown".
- **A CVE the scanner has not reported is "possibly exposed"** by product name, not "0 exposed": silence is not
  proof.
- **Freshness is measured from the snapshot date**, because the dataset is a snapshot; in production it is `now()`.

## 6. Cut, next and multi-tenant scale

### Cut

- Authentication and tenancy: not needed for the assignment.
- X and Reddit: no access.
- Reading full articles: the feed title and summary are used.
- Version matching: the scanner's findings are used instead.
- Alerting: out of scope.
- Materialized views: indexes are fast enough ([performance.md](evidence/performance.md)).

### Next

- Version matching from an inventory table, for CVEs the scanner has not reported.
- Reading full articles.
- NVD's change feed instead of re-checks.
- Vendor advisory feeds.
- Alerts and a remediation action from the story.
- **Calibrate the EPSS cut-off on more runs.** On the 5 Dec refresh EPSS 0.1+ admitted no extra story: the 26 stories
  at 0.1+ were already in by KEV, a public exploit or CVSS 9+, and fresh CVEs score low or have no EPSS yet (20 of
  101 under 3 days old). EPSS helps days after publication, so a rejected CVE needs another look then.

### At multi-tenant scale

- **News is global, exposure is per tenant**: a CVE is the same for everyone, the devices are not.
- **Exposure is precomputed per tenant and CVE**, updated when a scan lands.
- **Every query is tenant-scoped**, with row-level security as a second guard.
- **AI cost stays flat**: text is written once per story, not per tenant.
