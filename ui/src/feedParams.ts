import { useSearchParams } from 'react-router-dom';
import type { FeedParams } from './api/stories';
import type { FeedWindow, StoryFilter } from './api/types';

export const FILTERS: { value: StoryFilter; label: string }[] = [
  { value: 'exploited', label: 'Exploited' },
  { value: 'critical', label: 'Critical' },
  { value: 'zero-day', label: 'Zero-days' },
  { value: 'kev', label: "On CISA's list" },
  { value: 'ransomware', label: 'Ransomware' },
  { value: 'public-exploit', label: 'Public exploit' },
];
export const WINDOWS: { value: FeedWindow; label: string }[] = [
  { value: '24h', label: '24 hours' },
  { value: '7d', label: '7 days' },
  { value: '30d', label: '30 days' },
];
type Select = { label: string; options: Record<string, string> };
export const SELECTS: Record<'exposure' | 'severity' | 'fix' | 'source', Select> = {
  exposure: {
    label: 'Your exposure',
    options: {
      affected: 'Affects you',
      possible: 'May affect you',
      'not-found': 'None found',
      'not-checked': 'Not scanned yet',
    },
  },
  severity: {
    label: 'Severity',
    options: {
      critical: 'Critical (9.0+)',
      high: 'High (7.0–8.9)',
      medium: 'Medium (4.0–6.9)',
      low: 'Low (below 4.0)',
      unrated: 'Not rated',
    },
  },
  fix: { label: 'Fix', options: { available: 'Fix available', none: 'No fix listed' } },
  source: {
    label: 'Source',
    options: {
      'cisa-kev': 'CISA KEV',
      thehackernews: 'The Hacker News',
      securityweek: 'SecurityWeek',
      hackernews: 'Hacker News',
      bluesky: 'Bluesky',
    },
  },
};
export type SelectName = keyof typeof SELECTS;
export const SELECT_NAMES = Object.keys(SELECTS) as SelectName[];
export const MAX_SEARCH_LENGTH = 100;

export const NO_FILTERS: Partial<FeedParams> = {
  filter: [],
  exposure: undefined,
  severity: undefined,
  fix: undefined,
  source: undefined,
  search: undefined,
};

export const hasSelectOrSearch = (params: FeedParams): boolean =>
  params.search !== undefined || SELECT_NAMES.some((name) => params[name] !== undefined);

const toQuery = ({ filter, page, ...rest }: FeedParams): Record<string, string> => {
  const values = Object.entries({ ...rest, filter: filter.join(','), page: String(page) });
  return Object.fromEntries(values.filter((entry): entry is [string, string] => Boolean(entry[1])));
};

// Unknown values in the URL are ignored.
export const useFeedParams = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const select = (name: SelectName): string | undefined =>
    Object.keys(SELECTS[name].options).find((value) => value === searchParams.get(name));
  const tags = (searchParams.get('filter') ?? '').split(',');
  const params: FeedParams = {
    window: WINDOWS.find((option) => option.value === searchParams.get('window'))?.value ?? '30d',
    filter: FILTERS.map((option) => option.value).filter((value) => tags.includes(value)),
    exposure: select('exposure'),
    severity: select('severity'),
    fix: select('fix'),
    source: select('source'),
    sort: searchParams.get('sort') === 'newest' ? 'newest' : 'exposure',
    search: searchParams.get('search')?.trim().slice(0, MAX_SEARCH_LENGTH) || undefined,
    page: Math.max(1, Number.parseInt(searchParams.get('page') ?? '', 10) || 1),
  };
  const update = (next: Partial<FeedParams>) =>
    setSearchParams(toQuery({ ...params, page: 1, ...next }));
  return { params, update };
};
