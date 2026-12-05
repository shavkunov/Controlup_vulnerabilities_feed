export type FeedWindow = '24h' | '7d' | '30d';
export type FeedSort = 'exposure' | 'newest';
export type StoryFilter =
  'exploited' | 'critical' | 'zero-day' | 'kev' | 'ransomware' | 'public-exploit';
export type ExposureLevel = 'affected' | 'possible' | 'not-found' | 'not-checked';
export type ExposureState = 'exposed' | 'fixed' | 'unknown' | 'possible';

export type Page<Item> = {
  data: Item[];
  pagination: { currentPage: number; pageSize: number; totalRecords: number; numPages: number };
};

export type Badges = {
  isZeroDay: boolean;
  isExploited: boolean;
  isCritical: boolean;
  isKev: boolean;
  isRansomware: boolean;
  hasPublicExploit: boolean;
};

export type Exposure = {
  level: ExposureLevel;
  totalDevices: number;
  exposedDevices: number;
  exposedApplications: number;
  unknownDevices: number;
  fixedDevices: number;
  remediableDevices: number;
  isInCatalog: boolean;
  possibleDevices: number;
  possibleApplications: string[];
  topApplication: string | null;
  firstAction: string;
};

// A story of the same product and fixing release, listed on the grouped feed card.
export type FixMember = {
  cveId: string;
  headline: string;
  cvssScore: number | null;
  isExploited: boolean;
  nvd: string;
};

export type StoryCard = {
  cveId: string;
  headline: string;
  summary: string;
  writtenBy: 'ai' | 'rule';
  productName: string | null;
  publishedAt: string;
  bumpedAt: string;
  firstSeenAt: string;
  latestEvent: { kind: string; detail: string } | null;
  leadSource: { source: string; label: string; url: string } | null;
  sourceCount: number;
  publicationCount: number;
  badges: Badges;
  severity: {
    cvssScore: number | null;
    cvssVersion: string | null;
    epssScore: number | null;
    epssPercentile: number | null;
    exploitation: 'none' | 'poc' | 'active' | null;
    kevAdded: string | null;
    fixedVersions: string[];
    hasFix: boolean;
  };
  links: {
    nvd: string;
    kev: string | null;
    epss: string | null;
    advisory: string | null;
    patch: string | null;
    exploit: string | null;
  };
  exposure: Exposure;
  // Feed only: every story fixed by the same release of the same product, riskiest first.
  sameFix?: FixMember[];
};

export type StoryEvent = {
  kind: string;
  detail: string;
  oldValue: string | null;
  newValue: string | null;
  sourceUrl: string;
  occurredAt: string;
  detectedAt: string | null;
};

export type StoryArtifact = {
  kind: 'poc' | 'metasploit' | 'nuclei';
  url: string;
  title: string;
  detectedAt: string;
};

// A claim of the publications or a fact found at a primary source, as last checked. "verified" carries
// the evidence and its link; "unverified" is a claim no allowed source confirmed yet.
export type CheckedFact = {
  factType: 'severity' | 'active_exploitation' | 'public_poc' | 'fix_available';
  value: string;
  status: 'verified' | 'unverified';
  sourceUrl: string | null;
  evidence: string | null;
  isClaimed: boolean;
  verifiedAt: string;
};

export type StoryDetail = StoryCard & {
  applications: {
    name: string;
    exposedDevices: number;
    fixedDevices: number;
    versions: { version: string | null; exposedDevices: number; fixedDevices: number }[];
  }[];
  sources: { source: string; label: string; url: string; title: string; postedAt: string }[];
  events: StoryEvent[];
  artifacts: StoryArtifact[];
  checkedFacts: CheckedFact[];
  scan: { asOf: string | null; staleAfterDays: number };
};

export type Tally = { total: number; inEnvironment: number };

export type WeekSummary = {
  window: '7d';
  all: Tally;
  exploited: Tally;
  critical: Tally;
  zeroDay: Tally;
};

export type ExposureDevice = {
  deviceId: string;
  deviceName: string | null;
  osName: string | null;
  lastAppsReport: string | null;
  applications: string[];
  isRemediable: boolean;
  isStale: boolean;
};
