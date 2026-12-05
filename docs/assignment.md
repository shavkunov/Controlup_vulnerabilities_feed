# Assignment (verbatim)

Home assignment: "Vulnerability News" feature for ControlUp for Compliance

Due: review call on Sunday, 6 December, 14:00–15:00 Israel time. AI coding tools are encouraged.

## Context

ControlUp for Compliance helps IT and security teams find the vulnerabilities on their devices, prioritize them and patch them. New critical vulnerabilities are announced all the time, on X, Hacker News and security news sites, often hours before a team notices. Build a new page inside the product that shows this news as it breaks and tells the customer how exposed they are to each item.

## What to build

1. Collect: an AI process, built however you like, that picks up newly announced vulnerabilities from news sites and social posts (X, Hacker News, security news sites, vendor and CISA feeds). If you don't have X API access, use Bluesky or Reddit and tell us which one. Decide what is newsworthy and explain your rule.
2. Verify at the source: resolve each item to its CVE ID(s) and take facts only from primary sources (NVD, CISA KEV, the vendor advisory, EPSS). Posts are signals, not sources. Every fact on the page links to where it came from.
3. One story per vulnerability: when the same CVE comes back (a public proof of concept, a Metasploit module or Nuclei template, a new CVSS rating, added to CISA KEV), update the existing story and show what changed and when. No duplicates. Show how many sources report it and since when you have been following it.
4. Cross-reference with the customer's environment: use the devices and applications database we send you as the customer's environment. For each story show:
   - how many devices are exposed, and through which applications (for example, a Node.js flaw: 5 applications that use it, installed on 200 devices)
   - on which versions, and which devices already run a fixed version
   - which devices have not been scanned recently, so their status is unknown (unknown is not "not exposed")
5. The page: a news feed on a timeline, newest first, that reads like a news site:
   - the source's logo, a headline, a short plain-English description, and how long ago it was announced ("1 hour ago")
   - badges: Zero-day, Exploited now, Critical, On CISA's list, Ransomware-linked, Public exploit
   - severity facts: CVSS, EPSS, exploited in the wild, the fixed version or "no fix yet"
   - a "Your exposure" box on every story: devices, applications, unknown, and the one action to take first
   - filters (exploited, critical, zero-days, CISA, ransomware) and time windows (24 hours, 7 days, 30 days)
   - a summary at the top: how many exploited, critical and zero-day items arrived this week, and how many of them hit this environment
6. Design: it must look like part of ControlUp for Compliance today. See the product on our website and in our videos.

## Deliverables

- A mock-up in Claude Design that shows the flow of the feature: the feed, a single story, and the exposure drill-down.
- A repository that runs with one command, on the stack in the attached technical guideline (DEVELOPER_GUIDELINE.md).
- A short README: the architecture, what is done by AI and what by code, known gaps, and what you would build next.

## At the review

You will present the mock-up and run the feature live with us and our engineers, and we will ask you to change something during the call.

Use any tool you prefer; the result is what matters. If anything is unclear, make a reasonable call and note it in your README.
