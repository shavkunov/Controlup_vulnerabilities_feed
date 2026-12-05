import { env } from '../libs/env.js';
import { createLogger } from '../libs/logger.js';
import {
  type StoredStory,
  attachSources,
  findBadgeFacts,
  findStoredStories,
  listWindowCveIds,
  saveStory,
  updateBadges,
} from '../repositories/storyWriteRepository.js';
import { loadArtifactIndex } from './artifacts.js';
import { type StoryEvent, carryForward, dateByNvdHistory, eventsFor } from './changes.js';
import { findPublications } from '../repositories/claimRepository.js';
import { findExposedCveIds, findProductNames } from '../repositories/exposureRepository.js';
import { type Extractor, createExtractor, extractNew } from './extractor.js';
import { type StoryFacts, toFacts } from './facts.js';
import { sleep } from './http.js';
import {
  type Epss,
  type NvdChange,
  fetchEpss,
  fetchKev,
  fetchNvd,
  fetchNvdHistory,
} from './primary.js';
import { FRESH_DAYS, badgesFor, isNewsworthy } from './rules.js';
import { type Resolver, createResolver, mergeStored, resolvePending } from './resolver.js';
import { type Signal, collectSignals } from './signals.js';
import { factProblems } from './storyChecks.js';
import {
  type DocumentVerifier,
  claimsFor,
  createDocumentVerifier,
  hasVendorEvent,
  verifyCve,
} from './verifier.js';
import { type StoryText, type StoryWriter, createStoryWriter, ruleText } from './writer.js';

const log = createLogger('[NEWS-REFRESH]');
const MAX_LOOKUPS_PER_RUN = 60;
const HOUR_MS = 3_600_000;
// Followed stories are checked at NVD every hour whether or not anyone posts about them.
const RECHECK_AFTER_MS = HOUR_MS;
const REJECTED_RECHECK_AFTER_MS = 6 * HOUR_MS;
const AI_RETRY_AFTER_MS = 6 * HOUR_MS;
// FIRST publishes EPSS once a day.
const EPSS_AFTER_MS = 24 * HOUR_MS;
// ponytail: in-memory, so a restart re-checks rejected candidates once; a table if restarts are frequent.
const rejectedAt = new Map<string, number>();
// NVD allows 5 requests per 30 s without a key and 50 with one.
export const nvdDelayMs = (): number => (env.NVD_API_KEY ? 700 : 6500);

export type RefreshResult = { checked: number; saved: number; skipped: number; failed: number };

const groupByCve = (signals: Signal[]): Map<string, Signal[]> => {
  const groups = new Map<string, Signal[]>();
  for (const signal of signals) {
    for (const cveId of signal.cveIds) {
      groups.set(cveId, [...(groups.get(cveId) ?? []), signal]);
    }
  }
  return groups;
};

const latestPost = (signals: Signal[]): number =>
  Math.max(...signals.map((signal) => signal.postedAt.getTime()));

// AI text that states a number or an exploitation status the verified facts do not support is
// replaced by the source wording. Kept AI text is checked too: a re-check can change the facts.
const checkedText = (facts: StoryFacts, text: StoryText): StoryText => {
  const problems = text.writtenBy === 'ai' ? factProblems(facts, text) : [];
  if (problems.length === 0) {
    return text;
  }
  log.warn('refresh.ai_text_rejected', { cveId: facts.cveId, problems });
  return ruleText(facts);
};

const withFallback = async <Value>(
  name: string,
  load: () => Promise<Value>,
  fallback: Value,
): Promise<Value> => {
  try {
    return await load();
  } catch (error) {
    log.warn('refresh.feed_unavailable', { feed: name, error });
    return fallback;
  }
};

type WrittenText = StoryText & { textAttemptedAt: Date | null };

// The writer is asked for a new story, when a verified fact changed, and every 6 hours while the text is
// still the source wording. AI text on record stays when the new attempt gives none.
const writeText = async (
  story: StoredStory | null,
  facts: StoryFacts,
  hasChanges: boolean,
  writer: StoryWriter,
  now: Date,
): Promise<WrittenText> => {
  const onRecord: StoryText =
    story?.writtenBy === 'ai'
      ? { headline: story.headline, summary: story.summary, writtenBy: story.writtenBy }
      : ruleText(facts);
  const kept = checkedText(facts, onRecord);
  const lastAttempt = story?.textAttemptedAt ?? null;
  const isRetryDue =
    story?.writtenBy === 'rule' &&
    now.getTime() - (lastAttempt?.getTime() ?? 0) >= AI_RETRY_AFTER_MS;
  if (story && !hasChanges && !isRetryDue) {
    return { ...kept, textAttemptedAt: lastAttempt };
  }
  const written = await writer(facts);
  const fresh = checkedText(facts, written);
  return { ...(fresh.writtenBy === 'ai' ? fresh : kept), textAttemptedAt: now };
};

// Changes read from NVD get their date and id from NVD's history; without it, the detection time.
const confirmedEvents = async (
  cveId: string,
  events: StoryEvent[],
  lastVerifiedAt: Date,
  delayMs: number,
): Promise<StoryEvent[]> => {
  if (!events.some((event) => event.nvdChange)) {
    return events;
  }
  await sleep(delayMs);
  const history = await withFallback<NvdChange[] | null>(
    'nvd-history',
    () => fetchNvdHistory(cveId),
    null,
  );
  if (!history) {
    return events;
  }
  const dated = dateByNvdHistory(events, history, lastVerifiedAt);
  for (const { kind, detail } of dated.unconfirmed) {
    log.warn('refresh.change_not_in_nvd_history', { cveId, kind, detail });
  }
  return dated.events;
};

// Applies the current badge rules to every stored story, so a rule change shows after a restart.
export const rebadgeStories = async (): Promise<void> => {
  const rows = await findBadgeFacts();
  await updateBadges(rows.map((row) => ({ cveId: row.cveId, ...badgesFor(row) })));
};

type RefreshOptions = {
  now?: Date;
  writer?: StoryWriter;
  extract?: Extractor | null;
  resolve?: Resolver | null;
  verifyDocument?: DocumentVerifier | null;
  delayMs?: number;
};

export const refreshNews = async ({
  now = new Date(),
  writer = createStoryWriter({ apiKey: env.OPENAI_API_KEY, model: env.OPENAI_MODEL }),
  extract = createExtractor({ apiKey: env.OPENAI_API_KEY, model: env.OPENAI_MODEL }),
  resolve = createResolver({ apiKey: env.OPENAI_API_KEY, model: env.OPENAI_MODEL }),
  verifyDocument = createDocumentVerifier({ apiKey: env.OPENAI_API_KEY, model: env.OPENAI_MODEL }),
  delayMs = nvdDelayMs(),
}: RefreshOptions = {}): Promise<RefreshResult> => {
  const since = new Date(now.getTime() - FRESH_DAYS * 86_400_000);
  const recheckBefore = now.getTime() - RECHECK_AFTER_MS;
  const retryRejectedBefore = now.getTime() - REJECTED_RECHECK_AFTER_MS;
  const kev = await fetchKev();
  const kevByCve = new Map(kev.map((entry) => [entry.cveID, entry]));
  const recentKev = kev.filter((entry) => new Date(`${entry.dateAdded}T00:00:00Z`) >= since);
  const productNames = await findProductNames();
  const collected = await collectSignals(since, recentKev, productNames);
  // The model reads which CVEs a publication is about; code does not guess them first.
  await extractNew(collected, extract);
  await resolvePending({
    resolve,
    kev,
    since,
    now,
    recheckBefore: new Date(retryRejectedBefore),
    delayMs,
  });
  const publications = await findPublications(since);
  const signals = mergeStored(collected, publications);
  const signalsByCve = groupByCve(signals);
  const exposed = await findExposedCveIds([...signalsByCve.keys()]);
  const exploits = await loadArtifactIndex();
  const windowIds = new Set(await listWindowCveIds(since));
  const stored = await findStoredStories([
    ...signalsByCve.keys(),
    ...windowIds,
    ...kevByCve.keys(),
    ...exploits.byCve.keys(),
  ]);
  await attachSources(new Map([...signalsByCve].filter(([cveId]) => stored.has(cveId))));

  // Stories with news in the window are followed; an older one again once posts mention it.
  const followed = [...stored].filter(([cveId]) => windowIds.has(cveId) || signalsByCve.has(cveId));
  // KEV changes and new Nuclei templates or Metasploit modules are visible here without asking NVD:
  // re-check those first, however old the story.
  const changed = [...stored].filter(([cveId, story]) => {
    const entry = kevByCve.get(cveId);
    const isRansomware = entry?.knownRansomwareCampaignUse === 'Known';
    const isKevChanged = (entry?.dateAdded ?? null) !== story.kevAdded;
    const artifacts = exploits.byCve.get(cveId) ?? [];
    const hasNewArtifact = artifacts.some(({ url }) => !story.artifactUrls.includes(url));
    return isKevChanged || isRansomware !== story.isRansomware || hasNewArtifact;
  });
  const newCandidates = [...signalsByCve]
    .filter(([cveId]) => !stored.has(cveId))
    .filter(([cveId]) => (rejectedAt.get(cveId) ?? 0) < retryRejectedBefore)
    // The customer's own CVEs take the NVD budget first.
    .sort(
      ([leftId, left], [rightId, right]) =>
        Number(exposed.has(rightId)) - Number(exposed.has(leftId)) ||
        latestPost(right) - latestPost(left),
    );
  const isDue = (story: StoredStory): boolean => story.verifiedAt.getTime() < recheckBefore;
  const due = followed
    .filter(([, story]) => isDue(story))
    .sort(([, left], [, right]) => left.verifiedAt.getTime() - right.verifiedAt.getTime());
  const cveIds = [...new Set([...changed, ...newCandidates, ...due].map(([cveId]) => cveId))].slice(
    0,
    MAX_LOOKUPS_PER_RUN,
  );

  const epssIds = cveIds.filter((cveId) => {
    const checkedAt = stored.get(cveId)?.epssCheckedAt?.getTime() ?? 0;
    return now.getTime() - checkedAt >= EPSS_AFTER_MS;
  });
  const epss = await withFallback('epss', () => fetchEpss(epssIds), new Map<string, Epss>());
  const result: RefreshResult = { checked: cveIds.length, saved: 0, skipped: 0, failed: 0 };

  for (const [index, cveId] of cveIds.entries()) {
    if (index > 0) {
      await sleep(delayMs);
    }
    try {
      const nvd = await fetchNvd(cveId);
      const story = stored.get(cveId) ?? null;
      const verified =
        nvd && toFacts(nvd, kevByCve.get(cveId), epss.get(cveId), exploits.byCve.get(cveId));
      if (!nvd || !verified) {
        rejectedAt.set(cveId, now.getTime());
        result.skipped += 1;
        continue;
      }
      // Claims are checked against the primary sources and the vendor's document; facts are saved
      // whether or not a story follows, unverified claims are checked again on the next look-up.
      const claims = claimsFor(cveId, publications);
      const cveFacts = await verifyCve({ facts: verified, nvd, claims, verifyDocument, now });
      const isNews = isNewsworthy(verified, now) || hasVendorEvent(verified, cveFacts, now);
      if (!story && !isNews) {
        rejectedAt.set(cveId, now.getTime());
        result.skipped += 1;
        continue;
      }
      const facts = carryForward(verified, story);
      const cveSignals = signalsByCve.get(cveId) ?? [];
      const found = eventsFor(story, facts, cveSignals, now);
      const events = await confirmedEvents(cveId, found, story?.verifiedAt ?? now, delayMs);
      const text = await writeText(story, facts, events.length > 0, writer, now);
      const write = {
        ...facts,
        ...badgesFor(facts),
        ...text,
        hasArtifactBaseline: exploits.isComplete,
      };
      await saveStory(write, cveSignals, events, now);
      result.saved += 1;
    } catch (error) {
      result.failed += 1;
      log.warn('refresh.story_failed', { cveId, error });
    }
  }
  log.info('refresh.completed', {
    ...result,
    signals: signals.length,
    collected: collected.length,
    exposedCves: exposed.size,
  });
  return result;
};

export const startNewsRefresh = (): void => {
  if (env.NEWS_REFRESH_MINUTES === 0) {
    log.info('refresh.disabled');
    return;
  }
  let isRunning = false;
  const run = async (): Promise<void> => {
    if (isRunning) {
      return;
    }
    isRunning = true;
    try {
      await refreshNews();
    } catch (error) {
      log.error('refresh.failed', { error });
    } finally {
      isRunning = false;
    }
  };
  void run();
  setInterval(() => void run(), env.NEWS_REFRESH_MINUTES * 60_000).unref();
};
