import { type Artifact, referenceArtifacts, uniqueArtifacts } from './artifacts.js';
import { type Epss, type KevEntry, type NvdCve, parseNvdTime } from './primary.js';
import { isHttpUrl } from './signals.js';

export type Exploitation = 'none' | 'poc' | 'active';

export type StoryFacts = {
  cveId: string;
  description: string;
  kevName: string | null;
  vendor: string | null;
  product: string | null;
  publishedAt: Date;
  cvssScore: number | null;
  cvssVersion: string | null;
  epssScore: number | null;
  epssPercentile: number | null;
  exploitation: Exploitation | null;
  kevAdded: string | null;
  isRansomware: boolean;
  fixedVersions: string[];
  advisoryUrl: string | null;
  patchUrl: string | null;
  exploitUrl: string | null;
  artifacts: Artifact[];
};

const CVSS_PREFERENCE = ['cvssMetricV31', 'cvssMetricV40', 'cvssMetricV30'] as const;

const pickCvss = (metrics: NvdCve['metrics']): { score: number; version: string } | null => {
  for (const key of CVSS_PREFERENCE) {
    const list = metrics?.[key] ?? [];
    const metric = list.find((entry) => entry.type === 'Primary') ?? list[0];
    if (metric) {
      return { score: metric.cvssData.baseScore, version: metric.cvssData.version };
    }
  }
  return null;
};

const pickExploitation = (metrics: NvdCve['metrics']): Exploitation | null => {
  const options = metrics?.ssvcV203?.[0]?.ssvcData.options ?? [];
  const option = options.find((entry) => 'exploitation' in entry || 'Exploitation' in entry);
  const value = (option?.exploitation ?? option?.Exploitation ?? '').toLowerCase();
  return value === 'none' || value === 'poc' || value === 'active' ? value : null;
};

const isVersion = (value: string | undefined): value is string =>
  value !== undefined && value !== '*' && /\d/.test(value);

type CnaItem = NonNullable<NvdCve['affected']>[number]['affectedData'][number];
type CnaVersion = NonNullable<CnaItem['versions']>[number];
type Fix = { product: string; version: string | undefined };

// "< 2.27.7" or ">= 2.28.0, < 2.28.6" (GitHub's CNA) ends before the first fixed version;
// "<= 2.27.6" names the last affected one, so it gives none.
const RANGE_END = /<\s*([^=\s,][^\s,]*)\s*$/;

// CNA records give the first fixed version as an affected range's lessThan, as the end of a range
// string, as the point where a range turns unaffected (Erlang: changes[].at), or as an unaffected
// branch start ("5.10.275, lessThanOrEqual 5.10.*"); git ranges carry commit ids.
const cnaFixedVersions = (version: CnaVersion): (string | undefined)[] => {
  if (version.versionType === 'git') {
    return [];
  }
  if (version.status === 'affected') {
    const unaffectedFrom = (version.changes ?? [])
      .filter((change) => change.status === 'unaffected')
      .map((change) => change.at);
    return [version.lessThan ?? version.version?.match(RANGE_END)?.[1], ...unaffectedFrom];
  }
  return [version.status === 'unaffected' && version.lessThanOrEqual ? version.version : undefined];
};

// Two range strings open at the bottom in one product entry ("< 33.7" … "< 2.27.7") are two
// packages the record does not name (GeoServer and GeoTools in CVE-2026-120705): those fixes are not
// shown. Apple's "unspecified, lessThan 17.5" and "unspecified, lessThan 16.7.8" are branches of one
// product and stay.
const mixesVersionLines = (item: CnaItem): boolean =>
  (item.versions ?? []).filter(
    (version) => version.status === 'affected' && /^\s*</.test(version.version ?? ''),
  ).length > 1;

const cnaFixes = (cve: NvdCve): Fix[] =>
  (cve.affected ?? []).flatMap((source) =>
    source.affectedData
      .filter((item) => !mixesVersionLines(item))
      .flatMap((item) =>
        (item.versions ?? []).flatMap((version) =>
          cnaFixedVersions(version).map((fixed) => ({
            product: item.packageName ?? item.product ?? '',
            version: fixed,
          })),
        ),
      ),
  );

const cpeParts = (criteria: string) => {
  const [, , , , product = '', version = '*', update = '*'] = criteria.split(':');
  return { product: product.replaceAll('_', ' '), version, update };
};

const vulnerableMatches = (cve: NvdCve) =>
  (cve.configurations ?? []).flatMap((config) =>
    config.nodes.flatMap((node) => node.cpeMatch.filter((match) => match.vulnerable)),
  );

const PRE_RELEASE = /^(?:rc|alpha|beta|pre|dev|preview)\d*$/i;

// Versions NVD's analysis lists as vulnerable: exact CPE versions, with their update when it is not
// a pre-release ("openssh:10.6:p1" → 10.6p1 and "10.6 p1"), and inclusive range ends. A pre-release
// ("linux_kernel:6.15:rc1") does not make the release itself vulnerable.
const nvdVulnerableVersions = (cve: NvdCve): Set<string> =>
  new Set(
    vulnerableMatches(cve)
      .flatMap((match) => {
        const { version, update } = cpeParts(match.criteria);
        if (/^[-*]$/.test(update)) {
          return [version, match.versionEndIncluding];
        }
        const withUpdate = PRE_RELEASE.test(update)
          ? []
          : [`${version}${update}`, `${version} ${update}`];
        return [...withUpdate, match.versionEndIncluding];
      })
      .filter(isVersion)
      .map((version) => version.toLowerCase()),
  );

const cpeFixes = (cve: NvdCve): Fix[] =>
  vulnerableMatches(cve).map((match) => ({
    product: cpeParts(match.criteria).product,
    version: match.versionEndExcluding,
  }));

const productKey = (product: string): string => product.toLowerCase();
const isNamed = (product: string): boolean => !['', 'n/a'].includes(productKey(product));

const byProductThenNewest = (left: Fix, right: Fix): number =>
  productKey(left.product).localeCompare(productKey(right.product)) ||
  (right.version ?? '').localeCompare(left.version ?? '', 'en', { numeric: true });

// Every branch's first fixed version, newest first. When the fixes span several products (Safari,
// iOS, macOS) or packages (Erlang otp, ssl), each version carries that name. A version that NVD's
// analysis lists as vulnerable (an exact CPE version or an inclusive range end) is never called
// fixed, whoever names it: NVD's own range end (openssh 10.6 next to an exact 10.6 entry) or the
// publisher ("< 3.3" while NVD says "up to and including 3.3"). Interiors of NVD's ranges are not
// compared.
const pickFixedVersions = (cve: NvdCve): string[] => {
  const vulnerable = nvdVulnerableVersions(cve);
  const fromCna = cnaFixes(cve);
  const cnaVersions = new Set(fromCna.map((fix) => fix.version?.toLowerCase()));
  const fromCpe = cpeFixes(cve).filter((fix) => !cnaVersions.has(fix.version?.toLowerCase()));
  const fixes = [...fromCna, ...fromCpe]
    .filter((fix): fix is { product: string; version: string } => isVersion(fix.version))
    .filter((fix) => !vulnerable.has(fix.version.toLowerCase()))
    .sort(byProductThenNewest);
  const named = new Set(
    fixes
      .map((fix) => fix.product)
      .filter(isNamed)
      .map(productKey),
  );
  const labels = fixes.map((fix) =>
    named.size > 1 && isNamed(fix.product) ? `${fix.product} ${fix.version}` : fix.version,
  );
  return [...new Set(labels)];
};

const referenceWithTag = (cve: NvdCve, tag: string): string | null =>
  cve.references?.find((reference) => reference.tags?.includes(tag) && isHttpUrl(reference.url))
    ?.url ?? null;

// KEV notes list the vendor advisory first (sometimes several, comma-separated): "https://vendor/advisory ; BOD 26-04: https://cisa… ;
// https://nvd…". NVD tags advisories late for fresh CVEs.
const kevAdvisory = (kev?: KevEntry): string | null =>
  kev?.notes
    ?.split(/[;,]/)
    .map((note) => note.trim())
    .find(
      (note) => isHttpUrl(note) && !/^https?:\/\/(nvd\.nist\.gov|www\.cisa\.gov)\//.test(note),
    ) ?? null;

const pickVendorProduct = (
  cve: NvdCve,
  kev?: KevEntry,
): { vendor: string | null; product: string | null } => {
  if (kev) {
    return { vendor: kev.vendorProject, product: kev.product };
  }
  const affected = cve.affected?.[0]?.affectedData[0];
  if (affected?.vendor || affected?.product) {
    return { vendor: affected.vendor ?? null, product: affected.product ?? null };
  }
  const cpeParts = cve.configurations?.[0]?.nodes[0]?.cpeMatch[0]?.criteria.split(':') ?? [];
  return { vendor: cpeParts[3] ?? null, product: cpeParts[4] ?? null };
};

export const toFacts = (
  cve: NvdCve,
  kev: KevEntry | undefined,
  epss: Epss | undefined,
  indexed: Artifact[] = [],
): StoryFacts => {
  const artifacts = uniqueArtifacts([...indexed, ...referenceArtifacts(cve)]);
  const cvss = pickCvss(cve.metrics);
  return {
    cveId: cve.id,
    description: cve.descriptions.find((entry) => entry.lang === 'en')?.value ?? '',
    kevName: kev?.vulnerabilityName ?? cve.cisaVulnerabilityName ?? null,
    ...pickVendorProduct(cve, kev),
    publishedAt: parseNvdTime(cve.published),
    cvssScore: cvss?.score ?? null,
    cvssVersion: cvss?.version ?? null,
    epssScore: epss?.score ?? null,
    epssPercentile: epss?.percentile ?? null,
    exploitation: pickExploitation(cve.metrics),
    kevAdded: kev?.dateAdded ?? null,
    isRansomware: kev?.knownRansomwareCampaignUse === 'Known',
    fixedVersions: pickFixedVersions(cve),
    advisoryUrl: referenceWithTag(cve, 'Vendor Advisory') ?? kevAdvisory(kev),
    patchUrl: referenceWithTag(cve, 'Patch'),
    exploitUrl: artifacts[0]?.url ?? null,
    artifacts,
  };
};
