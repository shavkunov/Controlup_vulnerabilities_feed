import { createLogger } from '../libs/logger.js';
import type { Publication } from '../repositories/claimRepository.js';
import { sleep } from './http.js';
import {
  type KevEntry,
  type NvdCve,
  fetchAdvisory,
  fetchNvd,
  kevCatalogUrl,
  nvdDetailUrl,
  searchNvd,
} from './primary.js';
import { extractCveIds } from './signals.js';

const log = createLogger('[CANDIDATES]');
const DAY_MS = 86_400_000;
const MAX_IDS = 10;
const MAX_CANDIDATES = 20;
const MAX_RECORD_LENGTH = 800;
// NVD accepts at most 120 days; a publication is at most 30 days old.
const SEARCH_DAYS_BEFORE_POST = 85;
const KEV_DAYS_AROUND_POST = 30;

export type Candidate = { cveId: string; records: { text: string; url: string }[] };

export const normalize = (text: string): string =>
  text.toLowerCase().replace(/[‘’]/g, "'").replace(/[“”]/g, '"').replace(/\s+/g, ' ').trim();

const nvdCandidate = (nvd: NvdCve): Candidate[] => {
  const description = nvd.descriptions.find(({ lang }) => lang === 'en')?.value ?? '';
  const isWithdrawn = description === '' || description.startsWith('Rejected reason');
  const text = `${nvd.id}: ${description}`.slice(0, MAX_RECORD_LENGTH);
  return isWithdrawn ? [] : [{ cveId: nvd.id, records: [{ text, url: nvdDetailUrl(nvd.id) }] }];
};

const isSameName = (left: string, right: string): boolean => {
  const [one, other] = [normalize(left), normalize(right)];
  return one !== '' && other !== '' && (one.includes(other) || other.includes(one));
};

const kevRecord = (entry: KevEntry) => ({
  text: `CISA lists it as exploited since ${entry.dateAdded}: ${entry.vendorProject} ${entry.product}: ${entry.vulnerabilityName}`,
  url: kevCatalogUrl(entry.cveID),
});

const kevCandidates = ({ signal, claim }: Publication, kev: KevEntry[]): Candidate[] =>
  kev
    .filter(
      (entry) =>
        Math.abs(new Date(entry.dateAdded).getTime() - signal.postedAt.getTime()) <=
          KEV_DAYS_AROUND_POST * DAY_MS &&
        isSameName(entry.product, claim.product ?? '') &&
        (claim.vendor === null || isSameName(entry.vendorProject, claim.vendor)),
    )
    .map((entry) => ({ cveId: entry.cveID, records: [] }));

type Lookup = {
  byId: (cveId: string) => Promise<NvdCve | null>;
  search: (query: string, postedAt: Date) => Promise<NvdCve[]>;
};

const advisoryIds = async (url: string): Promise<string[]> => {
  try {
    const page = await fetchAdvisory(url);
    const ids = extractCveIds(page);
    // More ids than one advisory would name: an index page, which says nothing about this one.
    return ids.length <= MAX_IDS ? ids : [];
  } catch (error) {
    log.warn('candidates.advisory_unavailable', { url, error });
    return [];
  }
};

const findByIds = async (cveIds: string[], lookup: Lookup): Promise<Candidate[]> => {
  const candidates: Candidate[] = [];
  for (const cveId of cveIds.slice(0, MAX_IDS)) {
    const nvd = await lookup.byId(cveId);
    candidates.push(...(nvd ? nvdCandidate(nvd) : []));
  }
  return candidates;
};

// Deterministic: ids the publication names are looked up directly; without any, the official
// advisories it links, CISA KEV and NVD's keyword search propose candidates.
export const findCandidates = async (
  publication: Publication,
  kev: KevEntry[],
  lookup: Lookup,
): Promise<Candidate[]> => {
  const { signal, claim } = publication;
  const named = claim.cve_ids;
  const kevById = new Map(kev.map((entry) => [entry.cveID, entry]));
  const withKev = (candidate: Candidate): Candidate => {
    const entry = kevById.get(candidate.cveId);
    return entry ? { ...candidate, records: [...candidate.records, kevRecord(entry)] } : candidate;
  };
  if (named.length > 0) {
    const found = await findByIds(named, lookup);
    return found.map(withKev);
  }
  const advisories = await Promise.all(claim.advisory_urls.map(advisoryIds));
  const fromAdvisories = await findByIds([...new Set(advisories.flat())], lookup);
  const fromSearch: NvdCve[] = [];
  for (const query of claim.search_queries) {
    fromSearch.push(...(await lookup.search(query, signal.postedAt)));
  }
  const distance = (nvd: NvdCve): number =>
    Math.abs(new Date(nvd.published).getTime() - signal.postedAt.getTime());
  fromSearch.sort((left, right) => distance(left) - distance(right));
  const unique = new Map<string, Candidate>();
  const all = [
    ...fromAdvisories,
    ...kevCandidates(publication, kev),
    ...fromSearch.flatMap(nvdCandidate),
  ];
  for (const candidate of all) {
    if (!unique.get(candidate.cveId)?.records.length) {
      unique.set(candidate.cveId, candidate);
    }
  }
  return [...unique.values()].slice(0, MAX_CANDIDATES).map(withKev);
};

export const nvdLookup = (now: Date, delayMs: number): Lookup & { requests: () => number } => {
  const cache = new Map<string, NvdCve | null>();
  let requests = 0;
  const paced = async <Value>(load: () => Promise<Value>): Promise<Value> => {
    requests += 1;
    try {
      return await load();
    } finally {
      await sleep(delayMs);
    }
  };
  return {
    requests: () => requests,
    byId: async (cveId) => {
      const known = cache.get(cveId);
      if (known !== undefined) {
        return known;
      }
      const nvd = await paced(() => fetchNvd(cveId));
      cache.set(cveId, nvd);
      return nvd;
    },
    search: (query, postedAt) => {
      const from = new Date(postedAt.getTime() - SEARCH_DAYS_BEFORE_POST * DAY_MS);
      return paced(() => searchNvd(query, from, now));
    },
  };
};
