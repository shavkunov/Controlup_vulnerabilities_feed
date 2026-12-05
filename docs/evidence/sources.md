# Why these news sources

Choice: **Bluesky** for early signals, **The Hacker News** as an edited news site. Facts still come only from
the primary sources: NVD, CISA KEV, EPSS and the vendor advisory. KEV is read on every refresh whatever
`NEWS_SOURCES` says (`refreshJob.ts`, `verifier.ts`, `candidates.ts`); the `cisa-kev` flag only turns each new
KEV entry into a news item by itself.

## Our own data

Query over `story_sources` and `story_events`, publications posted over one month. "Hours after NVD"
is the median time from NVD publication to the source's first post on the CVE. "Before KEV" counts CVEs the
source posted about before CISA listed them.

| Source | CVEs | First to report | Only here | Hours after NVD | Before KEV |
|---|---|---|---|---|---|
| Bluesky | 190 | 163 | 132 | 1.1 | 20 of 44 |
| CISA KEV | 44 | 23 | 0 | 126.7 | – |
| Hacker News | 19 | 6 | 0 | 14.3 | 4 of 9 |
| The Hacker News | 12 | 0 | 0 | 21.4 | 3 of 7 |
| SecurityWeek | 1 | 0 | 0 | 338.2 | 0 of 1 |

- Every CVE another source found, Bluesky found too; 132 of its 190 were found nowhere else.
- The news sites came 13–20 hours after Bluesky and added no CVE.
- The comparison is uneven: Bluesky ran all month, Hacker News 24 days, The Hacker News about 9 days,
  SecurityWeek 3 days. CISA KEV is "first" mostly for older CVEs listed before anyone posted.

Claims extracted per source over the same period (`publication_claims`): Bluesky 4,464 (992 with a CVE),
The Hacker News 56 (13), Hacker News 30 (3), SecurityWeek 20 (1).

## Sources not taken

- **Mastodon.** infosec.exchange's tag timeline answers HTTP 422 "This method requires an
  authenticated user", so it needs an account and a token. mastodon.social's `#cve` tag is open, but 36 of its last
  40 posts were bots (30 `EUVD_Bot`, which reposts the EU vulnerability database, 6 `thehackerwire`); 9 distinct
  CVEs in about two hours.
- **Hacker News (Algolia)** and **SecurityWeek**: no CVE that Bluesky missed, later than Bluesky.
- **X** needs paid API access; **Reddit** returns 403 to scripts ([architecture.md](../architecture.md) §6).

## Research

- Sabottke, Suciu, Dumitraș, *Vulnerability Disclosure in the Age of Social Media: Exploiting Twitter for
  Predicting Real-World Exploits*, USENIX Security 2015
  ([paper](https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/sabottke)): social
  posts are an early signal of exploitation, from a small community (about 32,000 users) and without full ground
  truth. Signals, not facts, as on this page.
- Jacobs et al., *Enhancing Vulnerability Prioritization* (EPSS v3, [arXiv 2302.14172](https://arxiv.org/abs/2302.14172)):
  EPSS counts Twitter mentions of a CVE over 7, 30 and 90 days among its features.
- The infosec community partly moved from Twitter to Mastodon after 2022
  ([DomainTools](https://www.domaintools.com/blog/nowhere-near-extinction-mastodon-one-year-later)); no study of
  vulnerability talk on Bluesky was found, so the Bluesky numbers above are our own.

## One mention is enough (5 Dec)

Earlier a CVE needed two Bluesky authors or one news-site article before it was checked. The rule was dropped: a
post is only a signal, and NVD, CISA KEV and EPSS decide whether the CVE is news, so a second author added nothing
but delay. One mention from any source now makes a CVE a candidate (`refreshJob.ts`, test "start a story from one
post").

## Run with Bluesky and The Hacker News

API restarted with `NEWS_SOURCES=bluesky,thehackernews`; the run took 17 minutes:
`refresh.completed` checked 60, saved 1, skipped 59, failed 0; 8,035 publications collected, 4,284 signals. Two NVD
lookups returned 503 three times and were left for a later run (`resolver.failed`).

- New claims: Bluesky 92 (7 resolved to a CVE), The Hacker News 8 (2).
- Links attached to stories: Bluesky 17 on 8 CVEs, The Hacker News 2 on 2 CVEs.
- Both The Hacker News CVEs were already on Bluesky, earlier and widely: CVE-2026-136858 (article 06:44, first
  post 22:19 the day before, 22 authors) and CVE-2026-137330 (article 09:33, first post 17:50 the day before,
  26 authors). The same pattern as the month above: the same CVEs, later.
- One new story: CVE-2026-77291 (Jans).
