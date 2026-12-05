import { createHash } from 'node:crypto';
import type { Artifact } from './artifacts.js';
import type { StoryFacts } from './facts.js';
import { type NvdChange, kevCatalogUrl, nvdDetailUrl } from './primary.js';
import { SOURCE_LABELS, type Signal } from './signals.js';

// The event text shows in the card byline, so it lists as many versions as the fixed-version fact.
const EVENT_FIXED_VERSIONS = 6;
// NVD's API can show a record change a little after its recorded time.
const NVD_HISTORY_SLACK_MS = 24 * 3_600_000;
// KEV dates an entry by day, and an entry can show up in the feed a few days after its date.
const KEV_DATE_SLACK_MS = 7 * 24 * 3_600_000;

export type StoryEvent = {
  kind:
    | 'published'
    | 'reported'
    | 'kev_added'
    | 'kev_removed'
    | 'exploited'
    | 'exploitation_changed'
    | 'ransomware_changed'
    | 'exploit_published'
    | 'cvss_changed'
    | 'fix_released'
    | 'fix_changed';
  detail: string;
  oldValue: string | null;
  newValue: string | null;
  sourceUrl: string;
  occurredAt: Date;
  // The change at the source this event reports; the detection day when the source names none.
  changeId: string;
  // Kinds of NVD record change that can be behind this event; undefined when NVD is not its source.
  nvdChange?: RegExp;
};

export type KnownFacts = Pick<
  StoryFacts,
  | 'cvssScore'
  | 'cvssVersion'
  | 'kevAdded'
  | 'exploitation'
  | 'isRansomware'
  | 'exploitUrl'
  | 'fixedVersions'
  | 'patchUrl'
> & { artifactUrls: string[]; hasArtifactBaseline: boolean; verifiedAt: Date };

const kevDay = (date: string): Date => new Date(`${date}T00:00:00Z`);

const hasFix = (facts: Pick<StoryFacts, 'fixedVersions' | 'patchUrl'>): boolean =>
  facts.fixedVersions.length > 0 || facts.patchUrl !== null;

// A fact the source does not state on this check is not a change: the last verified value stays.
export const carryForward = (verified: StoryFacts, known: KnownFacts | null): StoryFacts => {
  if (!known) {
    return verified;
  }
  const { cvssScore, cvssVersion } = verified.cvssScore === null ? known : verified;
  return {
    ...verified,
    cvssScore,
    cvssVersion,
    exploitation: verified.exploitation ?? known.exploitation,
    exploitUrl: verified.exploitUrl ?? known.exploitUrl,
  };
};

const firstEvents = (next: StoryFacts, signals: Signal[]): StoryEvent[] => {
  const values = { oldValue: null, newValue: null, changeId: 'first' };
  const events: StoryEvent[] = [
    {
      ...values,
      kind: 'published',
      detail: 'Published to NVD',
      sourceUrl: nvdDetailUrl(next.cveId),
      occurredAt: next.publishedAt,
    },
  ];
  const [first] = [...signals].sort(
    (left, right) => left.postedAt.getTime() - right.postedAt.getTime(),
  );
  if (first) {
    events.push({
      ...values,
      kind: 'reported',
      detail: `First reported by ${SOURCE_LABELS[first.source]}`,
      sourceUrl: first.url,
      occurredAt: first.postedAt,
    });
  }
  return events;
};

type Change = Pick<StoryEvent, 'kind' | 'detail' | 'oldValue' | 'newValue'>;

const exploitationChange = (known: KnownFacts, next: StoryFacts): Change | null => {
  const { exploitation: newValue } = next;
  const { exploitation: oldValue } = known;
  // A first assessment of "none" is not news.
  if (newValue === oldValue || (oldValue === null && newValue === 'none')) {
    return null;
  }
  // CISA's KEV listing says it is exploited; its SSVC value catching up or moving on is not news.
  if (next.kevAdded && (newValue === 'active' || oldValue === 'active')) {
    return null;
  }
  const values = { oldValue, newValue };
  if (newValue === 'active') {
    return { ...values, kind: 'exploited', detail: 'CISA reports active exploitation' };
  }
  const kind = 'exploitation_changed';
  if (oldValue === 'active') {
    return { ...values, kind, detail: 'CISA no longer reports active exploitation' };
  }
  return newValue === 'poc'
    ? { ...values, kind, detail: 'CISA reports a public proof of concept' }
    : { ...values, kind, detail: 'CISA no longer reports a public proof of concept' };
};

const cvssChange = (known: KnownFacts, next: StoryFacts): Change | null => {
  if (next.cvssScore === null || next.cvssScore === known.cvssScore) {
    return null;
  }
  const kind = 'cvss_changed';
  const newValue = `${next.cvssScore} (CVSS ${next.cvssVersion})`;
  if (known.cvssScore === null) {
    return { kind, detail: `CVSS rated ${next.cvssScore}`, oldValue: null, newValue };
  }
  // Another CVSS version is a new rating (NVD's own 3.1 next to the publisher's 4.0): say which.
  const isNewVersion = known.cvssVersion !== next.cvssVersion;
  const direction = next.cvssScore > known.cvssScore ? 'increased' : 'decreased';
  return {
    kind,
    detail: isNewVersion
      ? `CVSS ${known.cvssVersion} ${known.cvssScore} → CVSS ${next.cvssVersion} ${next.cvssScore}`
      : `CVSS ${direction}: ${known.cvssScore} → ${next.cvssScore}`,
    oldValue: `${known.cvssScore} (CVSS ${known.cvssVersion})`,
    newValue,
  };
};

const versionList = (versions: string[]): string => {
  const shown = versions.slice(0, EVENT_FIXED_VERSIONS).join(', ');
  const hidden = versions.length - EVENT_FIXED_VERSIONS;
  return hidden > 0 ? `${shown} and ${hidden} more` : shown;
};

const fixChange = (known: KnownFacts, next: StoryFacts): Change | null => {
  const before = known.fixedVersions;
  const after = next.fixedVersions;
  const values = { oldValue: before.join(', ') || null, newValue: after.join(', ') || null };
  if (before.length === 0 && after.length > 0) {
    return { ...values, kind: 'fix_released', detail: `Fixed in ${versionList(after)}` };
  }
  if (!hasFix(known) && hasFix(next)) {
    return { ...values, kind: 'fix_released', detail: 'Patch published', newValue: next.patchUrl };
  }
  const isSameSet = [...before].sort().join('\n') === [...after].sort().join('\n');
  if (isSameSet) {
    return null;
  }
  const detail =
    after.length > 0
      ? `Fixed versions changed to ${versionList(after)}`
      : 'Fixed versions no longer listed';
  return { ...values, kind: 'fix_changed', detail };
};

const artifactLabel = ({ kind, title }: Artifact): string => {
  if (kind === 'nuclei') {
    return 'Nuclei template available';
  }
  return kind === 'metasploit'
    ? `Metasploit module available: ${title}`
    : 'Public exploit listed by NVD';
};

const kevEvents = (known: KnownFacts | null, next: StoryFacts, now: Date): StoryEvent[] => {
  const base = { sourceUrl: kevCatalogUrl(next.cveId), occurredAt: now };
  const today = now.toISOString().slice(0, 10);
  const events: StoryEvent[] = [];
  if (next.kevAdded && !known?.kevAdded) {
    const listedAt = kevDay(next.kevAdded);
    // Listed again under its first date after a removal: the news is that we see it back.
    const isOldDate =
      known !== null && listedAt.getTime() < known.verifiedAt.getTime() - KEV_DATE_SLACK_MS;
    events.push({
      ...base,
      kind: 'kev_added',
      detail: 'Added to CISA KEV',
      oldValue: null,
      newValue: next.kevAdded,
      occurredAt: isOldDate ? now : listedAt,
      changeId: isOldDate ? today : next.kevAdded,
    });
  }
  if (known?.kevAdded && !next.kevAdded) {
    events.push({
      ...base,
      kind: 'kev_removed',
      detail: 'Removed from CISA KEV',
      oldValue: known.kevAdded,
      newValue: null,
      changeId: today,
    });
  }
  if (known?.kevAdded && next.kevAdded && next.isRansomware !== known.isRansomware) {
    events.push({
      ...base,
      kind: 'ransomware_changed',
      detail: next.isRansomware
        ? 'CISA links it to ransomware campaigns'
        : 'CISA no longer links it to ransomware campaigns',
      oldValue: known.isRansomware ? 'Known' : 'Unknown',
      newValue: next.isRansomware ? 'Known' : 'Unknown',
      changeId: today,
    });
  }
  return events;
};

const nvdEvents = (known: KnownFacts, next: StoryFacts, now: Date): StoryEvent[] => {
  const nvdUrl = nvdDetailUrl(next.cveId);
  const changeId = now.toISOString().slice(0, 10);
  const changes: { change: Change | null; nvdChange: RegExp; sourceUrl: string }[] = [
    { change: exploitationChange(known, next), nvdChange: /^SSVC/i, sourceUrl: nvdUrl },
    { change: cvssChange(known, next), nvdChange: /^CVSS/i, sourceUrl: nvdUrl },
    {
      change: fixChange(known, next),
      nvdChange: /^(?:Affected|CPE|Reference)/i,
      sourceUrl: next.patchUrl ?? nvdUrl,
    },
  ];
  return changes.flatMap(({ change, ...source }) =>
    change ? [{ ...change, ...source, occurredAt: now, changeId }] : [],
  );
};

const artifactEvents = (known: KnownFacts, next: StoryFacts, now: Date): StoryEvent[] => {
  if (!known.hasArtifactBaseline) {
    return [];
  }
  const knownUrls = new Set(known.artifactUrls);
  return next.artifacts
    .filter(({ url }) => !knownUrls.has(url))
    .map((artifact) => ({
      kind: 'exploit_published',
      detail: artifactLabel(artifact),
      oldValue: null,
      newValue: artifact.url,
      sourceUrl: artifact.url,
      occurredAt: now,
      changeId: artifact.url,
      nvdChange: artifact.kind === 'poc' ? /^Reference/i : undefined,
    }));
};

// Compares verified facts with the stored ones; nothing here is decided by the model.
export const eventsFor = (
  known: KnownFacts | null,
  next: StoryFacts,
  signals: Signal[],
  now: Date,
): StoryEvent[] => {
  if (!known) {
    return [...firstEvents(next, signals), ...kevEvents(null, next, now)];
  }
  return [
    ...kevEvents(known, next, now),
    ...nvdEvents(known, next, now),
    ...artifactEvents(known, next, now),
  ];
};

// NVD's change history dates each change and names its id. A difference NVD's history does not show
// since the last check comes from our own parser, so it is not an event.
export const dateByNvdHistory = (
  events: StoryEvent[],
  history: NvdChange[],
  lastVerifiedAt: Date,
): { events: StoryEvent[]; unconfirmed: StoryEvent[] } => {
  const since = lastVerifiedAt.getTime() - NVD_HISTORY_SLACK_MS;
  const recent = history
    .filter((change) => change.createdAt.getTime() >= since)
    .sort((left, right) => right.createdAt.getTime() - left.createdAt.getTime());
  const result = { events: [] as StoryEvent[], unconfirmed: [] as StoryEvent[] };
  for (const event of events) {
    const { nvdChange } = event;
    const match = recent.find((change) => change.types.some((type) => nvdChange?.test(type)));
    if (!nvdChange) {
      result.events.push(event);
    } else if (match) {
      result.events.push({ ...event, occurredAt: match.createdAt, changeId: match.id });
    } else {
      result.unconfirmed.push(event);
    }
  }
  return result;
};

export const fingerprintOf = (event: StoryEvent): string =>
  createHash('sha256')
    .update(JSON.stringify([event.kind, event.oldValue, event.newValue, event.changeId]))
    .digest('hex');
