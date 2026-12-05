import type { StoryFacts } from './facts.js';

export const FRESH_DAYS = 30;
const CRITICAL_CVSS = 9;
// ponytail: FIRST sets no official EPSS cut-off; 0.1 is the usual starting point, calibrate on our own data.
const LIKELY_EPSS = 0.1;
// Zero-day: CISA lists it as exploited no later than the day after NVD publishes it.
const ZERO_DAY_WINDOW_DAYS = 1;
const DAY_MS = 86_400_000;

export type Badges = {
  isExploited: boolean;
  isCritical: boolean;
  isKev: boolean;
  isRansomware: boolean;
  isZeroDay: boolean;
  hasPublicExploit: boolean;
};

const kevDate = (facts: Pick<StoryFacts, 'kevAdded'>): Date | null =>
  facts.kevAdded ? new Date(`${facts.kevAdded}T00:00:00Z`) : null;

export type BadgeFacts = Pick<
  StoryFacts,
  | 'cveId'
  | 'publishedAt'
  | 'cvssScore'
  | 'exploitation'
  | 'kevAdded'
  | 'isRansomware'
  | 'exploitUrl'
>;

export const badgesFor = (facts: BadgeFacts): Badges => {
  const addedToKev = kevDate(facts);
  const isKev = addedToKev !== null;
  const isExploited = isKev || facts.exploitation === 'active';
  const publishedDay = new Date(facts.publishedAt).setUTCHours(0, 0, 0, 0);
  const isExploitedAtDisclosure =
    addedToKev !== null && addedToKev.getTime() - publishedDay <= ZERO_DAY_WINDOW_DAYS * DAY_MS;
  return {
    isExploited,
    isCritical: (facts.cvssScore ?? 0) >= CRITICAL_CVSS,
    isKev,
    isRansomware: facts.isRansomware,
    isZeroDay: isExploitedAtDisclosure,
    hasPublicExploit: facts.exploitUrl !== null || facts.exploitation === 'poc',
  };
};

// One mention from any source makes a CVE a candidate; only facts verified at the primary sources
// decide whether it is news.
export const isNewsworthy = (facts: StoryFacts, now: Date): boolean => {
  const freshSince = now.getTime() - FRESH_DAYS * DAY_MS;
  const addedToKev = kevDate(facts);
  const isFresh =
    facts.publishedAt.getTime() >= freshSince ||
    (addedToKev !== null && addedToKev.getTime() >= freshSince);
  const badges = badgesFor(facts);
  const isLikelyExploited = (facts.epssScore ?? 0) >= LIKELY_EPSS;
  return (
    isFresh &&
    (badges.isExploited || badges.isCritical || badges.hasPublicExploit || isLikelyExploited)
  );
};
