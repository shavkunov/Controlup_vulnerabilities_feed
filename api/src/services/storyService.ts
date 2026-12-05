import { epssUrl, kevCatalogUrl, nvdDetailUrl } from '../ingestion/primary.js';
import { SOURCE_LABELS, type SourceName } from '../ingestion/signals.js';
import { AppError } from '../libs/errors.js';
import { type PageParams, toOffset, toPage } from '../libs/pagination.js';
import {
  type ApplicationVersion,
  type ExposureState,
  type ExposureSummary,
  findApplicationVersions,
  findExposureDevices,
  findExposureSummaries,
  findPossibleDevices,
  findPossibleExposure,
  findSnapshotTime,
} from '../repositories/exposureRepository.js';
import {
  type FeedQuery,
  type StoryRow,
  findArtifacts,
  findEvents,
  findSources,
  findStories,
  findStory,
  findWindowStories,
} from '../repositories/storyReadRepository.js';
import { findFacts } from '../repositories/factRepository.js';
import { groupByFix } from './fixGroups.js';

export const FEED_WINDOWS = { '24h': 1, '7d': 7, '30d': 30 } as const;
export type FeedWindow = keyof typeof FEED_WINDOWS;
export const STALE_AFTER_DAYS = 7;
const DAY_MS = 86_400_000;

const windowStart = (window: FeedWindow): Date =>
  new Date(Date.now() - FEED_WINDOWS[window] * DAY_MS);

const devices = (count: number): string => `${count} device${count === 1 ? '' : 's'}`;

const hasFix = (row: StoryRow): boolean => row.fixedVersions.length > 0 || row.patchUrl !== null;

export type Exposure = ExposureSummary & {
  possibleDevices: number;
  possibleApplications: string[];
};

export const EXPOSURE_LEVELS = ['affected', 'possible', 'not-found', 'not-checked'] as const;
export const FEED_SORTS = ['newest', 'exposure'] as const;
type ExposureLevel = (typeof EXPOSURE_LEVELS)[number];

// A CVE no scan has reported is "not-checked", never "not-found".
const exposureLevel = (exposure: Exposure): ExposureLevel => {
  if (exposure.exposedDevices > 0) {
    return 'affected';
  }
  if (exposure.isInCatalog) {
    return 'not-found';
  }
  return exposure.possibleDevices > 0 ? 'possible' : 'not-checked';
};

// "TYPO3" + "TYPO3 CMS" and "WP Media" + "WP Rocket" repeat the brand: the product alone is enough.
export const fullProductName = ({
  vendor,
  product,
}: Pick<StoryRow, 'vendor' | 'product'>): string | null => {
  // NVD writes "n/a" when the vendor is unknown.
  vendor = vendor === 'n/a' ? null : vendor;
  const brand = vendor?.toLowerCase().split(' ')[0];
  const isRepeated = Boolean(brand) && product?.toLowerCase().split(' ')[0] === brand;
  return (isRepeated ? product : [vendor, product].filter(Boolean).join(' ')) || null;
};

export const firstAction = (row: StoryRow, exposure: Exposure): string => {
  if (exposure.exposedDevices > 0) {
    const target = exposure.topApplication ?? 'the affected application';
    const onTarget = devices(exposure.topApplicationDevices);
    const moreApps = exposure.exposedApplications - 1;
    const others =
      moreApps > 0 ? ` (and ${moreApps} more application${moreApps === 1 ? '' : 's'})` : '';
    if (!hasFix(row) && exposure.remediableDevices === 0) {
      const lead = row.advisoryUrl ? 'Check the vendor advisory' : 'No fix listed yet';
      return `${lead}: apply the vendor's fix or mitigation on ${onTarget} running ${target}${others}`;
    }
    const [onlyFix] = row.fixedVersions.length === 1 ? row.fixedVersions : [];
    return `Update ${target} on ${onTarget}${onlyFix ? ` to ${onlyFix} or later` : ''}${others}`;
  }
  if (!exposure.isInCatalog) {
    const [application] = exposure.possibleApplications;
    if (application) {
      return `Check ${application} on ${devices(exposure.possibleDevices)}: they run it and no scan has assessed this CVE yet`;
    }
    const product = fullProductName(row) ?? 'the affected product';
    return `Check whether you run ${product}: no scan has reported this CVE yet`;
  }
  if (exposure.unknownDevices > 0) {
    return `Rescan ${devices(exposure.unknownDevices)} that have not reported in ${STALE_AFTER_DAYS}+ days`;
  }
  return 'No action: every device that reported it is fixed';
};

const toCard = (row: StoryRow, exposure: Exposure) => ({
  cveId: row.cveId,
  headline: row.headline,
  summary: row.summary,
  writtenBy: row.writtenBy,
  productName: fullProductName(row),
  publishedAt: row.publishedAt,
  bumpedAt: row.bumpedAt,
  firstSeenAt: row.firstSeenAt,
  latestEvent: row.latestKind ? { kind: row.latestKind, detail: row.latestDetail } : null,
  leadSource: row.leadSource
    ? {
        source: row.leadSource,
        label: SOURCE_LABELS[row.leadSource as SourceName] ?? row.leadSource,
        url: row.leadUrl,
      }
    : null,
  sourceCount: row.sourceCount,
  publicationCount: row.publicationCount,
  badges: {
    isZeroDay: row.isZeroDay,
    isExploited: row.isExploited,
    isCritical: row.isCritical,
    isKev: row.isKev,
    isRansomware: row.isRansomware,
    hasPublicExploit: row.hasPublicExploit,
  },
  severity: {
    cvssScore: row.cvssScore,
    cvssVersion: row.cvssVersion,
    epssScore: row.epssScore,
    epssPercentile: row.epssPercentile,
    exploitation: row.exploitation,
    kevAdded: row.kevAdded,
    fixedVersions: row.fixedVersions,
    hasFix: hasFix(row),
  },
  links: {
    nvd: nvdDetailUrl(row.cveId),
    kev: row.isKev ? kevCatalogUrl(row.cveId) : null,
    epss: row.epssScore === null ? null : epssUrl(row.cveId),
    advisory: row.advisoryUrl,
    patch: row.patchUrl,
    exploit: row.exploitUrl,
  },
  exposure: {
    level: exposureLevel(exposure),
    totalDevices: exposure.totalDevices,
    exposedDevices: exposure.exposedDevices,
    exposedApplications: exposure.exposedApplications,
    unknownDevices: exposure.unknownDevices,
    fixedDevices: exposure.fixedDevices,
    remediableDevices: exposure.remediableDevices,
    isInCatalog: exposure.isInCatalog,
    possibleDevices: exposure.possibleDevices,
    possibleApplications: exposure.possibleApplications,
    topApplication: exposure.topApplication,
    firstAction: firstAction(row, exposure),
  },
});

const storyProduct = (row: StoryRow) => ({
  cveId: row.cveId,
  vendor: row.vendor ?? '',
  product: row.product ?? '',
});

// One query for the page's findings, one for name matches of the CVEs no scan has reported.
const exposureByCve = async (rows: StoryRow[]): Promise<Map<string, Exposure>> => {
  const summaries = await findExposureSummaries(
    rows.map((row) => row.cveId),
    STALE_AFTER_DAYS,
  );
  const uncatalogued = new Set(
    summaries.filter((summary) => !summary.isInCatalog).map((summary) => summary.cveId),
  );
  const candidates = rows.filter((row) => uncatalogued.has(row.cveId)).map(storyProduct);
  const possible = candidates.length > 0 ? await findPossibleExposure(candidates) : [];
  const possibleByCve = new Map(possible.map((match) => [match.cveId, match]));
  return new Map(
    summaries.map((summary) => [
      summary.cveId,
      {
        ...summary,
        possibleDevices: possibleByCve.get(summary.cveId)?.possibleDevices ?? 0,
        possibleApplications: possibleByCve.get(summary.cveId)?.possibleApplications ?? [],
      },
    ]),
  );
};

const exposureOf = (exposures: Map<string, Exposure>, cveId: string): Exposure => {
  const exposure = exposures.get(cveId);
  if (!exposure) {
    throw new Error(`exposure summary missing for ${cveId}`);
  }
  return exposure;
};

type FeedParams = PageParams &
  Omit<FeedQuery, 'since'> & {
    window: FeedWindow;
    exposure?: ExposureLevel;
    sort: (typeof FEED_SORTS)[number];
  };

// "exposure": stories that affect or may affect the customer come first, each group newest first.
const exposureRank = (level: ExposureLevel): number => Math.min(EXPOSURE_LEVELS.indexOf(level), 2);

export const getFeed = async ({
  window,
  exposure,
  sort,
  page,
  pageSize,
  ...filters
}: FeedParams) => {
  const query = { since: windowStart(window), ...filters };
  const params = { page, pageSize };
  // ponytail: exposure is computed, not stored, and stories group by fix, so the feed reads every
  // story of the window (about 200 in 30 days); store both per story if windows grow to thousands.
  const rows = await findStories(query);
  const summaries = await exposureByCve(rows);
  const cards = rows.map((row) => toCard(row, exposureOf(summaries, row.cveId)));
  const matches = cards.filter((card) => !exposure || card.exposure.level === exposure);
  if (sort === 'exposure') {
    // Array.sort is stable: the newest-first order holds inside each group.
    matches.sort(
      (one, other) => exposureRank(one.exposure.level) - exposureRank(other.exposure.level),
    );
  }
  const groups = groupByFix(matches);
  const offset = toOffset(params);
  return toPage(groups.slice(offset, offset + pageSize), groups.length, params);
};

export const getWeekSummary = async () => {
  const stories = await findWindowStories(windowStart('7d'));
  const exposures = await findExposureSummaries(
    stories.map((story) => story.cveId),
    STALE_AFTER_DAYS,
  );
  const summaries = new Map(exposures.map((exposure) => [exposure.cveId, exposure]));
  const isHit = (cveId: string): boolean => (summaries.get(cveId)?.exposedDevices ?? 0) > 0;
  const tally = (isIncluded: (story: (typeof stories)[number]) => boolean) => {
    const included = stories.filter(isIncluded);
    return {
      total: included.length,
      inEnvironment: included.filter((story) => isHit(story.cveId)).length,
    };
  };
  return {
    window: '7d' as const,
    all: tally(() => true),
    exploited: tally((story) => story.isExploited),
    critical: tally((story) => story.isCritical),
    zeroDay: tally((story) => story.isZeroDay),
  };
};

const getStoryRow = async (cveId: string): Promise<StoryRow> => {
  const row = await findStory(cveId);
  if (!row) {
    throw new AppError(404, 'STORY_NOT_FOUND', `no story for ${cveId}`);
  }
  return row;
};

const groupApplications = (rows: ApplicationVersion[]) =>
  rows
    .filter((row) => row.isTotal)
    .map((total) => ({
      name: total.application,
      exposedDevices: total.exposedDevices,
      fixedDevices: total.fixedDevices,
      versions: rows
        .filter((row) => !row.isTotal && row.application === total.application)
        .map(({ version, exposedDevices, fixedDevices }) => ({
          version,
          exposedDevices,
          fixedDevices,
        })),
    }));

export const getStoryDetail = async (cveId: string) => {
  const row = await getStoryRow(cveId);
  const summaries = await exposureByCve([row]);
  const applications = await findApplicationVersions(cveId, STALE_AFTER_DAYS);
  const sources = await findSources(cveId);
  const events = await findEvents(cveId);
  const artifacts = await findArtifacts(cveId);
  const checkedFacts = await findFacts(cveId);
  const asOf = await findSnapshotTime();
  return {
    ...toCard(row, exposureOf(summaries, cveId)),
    applications: groupApplications(applications),
    sources: sources.map((source) => ({
      ...source,
      label: SOURCE_LABELS[source.source as SourceName] ?? source.source,
    })),
    events,
    artifacts,
    checkedFacts,
    scan: { asOf, staleAfterDays: STALE_AFTER_DAYS },
  };
};

export const getStoryDevices = async (cveId: string, state: ExposureState, page: PageParams) => {
  const row = await getStoryRow(cveId);
  const summaries = await exposureByCve([row]);
  const summary = exposureOf(summaries, cveId);
  const totals = {
    exposed: summary.exposedDevices,
    fixed: summary.fixedDevices,
    unknown: summary.unknownDevices,
    possible: summary.possibleDevices,
  };
  const devicesPage =
    state === 'possible'
      ? await findPossibleDevices(storyProduct(row), STALE_AFTER_DAYS, page)
      : await findExposureDevices(cveId, STALE_AFTER_DAYS, state, page);
  return toPage(devicesPage, totals[state], page);
};
