import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { apiClient } from '../api/client';
import type { Page, StoryCard, WeekSummary } from '../api/types';
import { FeedPage } from './FeedPage';

const tally = { total: 1, inEnvironment: 1 };
const SUMMARY: WeekSummary = {
  window: '7d',
  all: tally,
  exploited: tally,
  critical: tally,
  zeroDay: tally,
};

const STORY: StoryCard = {
  cveId: 'CVE-2026-125350',
  headline: 'Google Chromium Use-After-Free Vulnerability',
  summary: 'Use after free in XML in Google Chrome.',
  writtenBy: 'rule',
  productName: 'Google Chrome',
  publishedAt: '2026-11-10T18:17:35.237Z',
  bumpedAt: '2026-11-10T18:17:35.237Z',
  firstSeenAt: '2026-11-29T19:47:00.000Z',
  latestEvent: { kind: 'kev_added', detail: 'Added to CISA KEV' },
  leadSource: { source: 'cisa-kev', label: 'CISA KEV', url: 'https://www.cisa.gov/kev' },
  sourceCount: 2,
  publicationCount: 12,
  badges: {
    isZeroDay: true,
    isExploited: true,
    isCritical: false,
    isKev: true,
    isRansomware: false,
    hasPublicExploit: false,
  },
  severity: {
    cvssScore: 8.8,
    cvssVersion: '3.1',
    epssScore: 0.068,
    epssPercentile: 0.94776,
    exploitation: 'active',
    kevAdded: '2026-11-10',
    fixedVersions: ['157.0.8103.50'],
    hasFix: true,
  },
  links: {
    nvd: 'https://nvd.nist.gov/vuln/detail/CVE-2026-125350',
    kev: 'https://www.cisa.gov/kev',
    epss: 'https://api.first.org/data/v1/epss?cve=CVE-2026-125350',
    advisory: 'https://chromereleases.googleblog.com/',
    patch: null,
    exploit: null,
  },
  exposure: {
    level: 'affected',
    totalDevices: 400,
    exposedDevices: 26,
    exposedApplications: 1,
    unknownDevices: 95,
    fixedDevices: 128,
    remediableDevices: 26,
    isInCatalog: true,
    possibleDevices: 0,
    possibleApplications: [],
    topApplication: 'Google Chrome',
    firstAction: 'Update Google Chrome on 26 devices to 157.0.8103.50 or later',
  },
};

const page = (data: StoryCard[]): Page<StoryCard> => ({
  data,
  pagination: {
    currentPage: 1,
    pageSize: 50,
    totalRecords: data.length,
    numPages: data.length ? 1 : 0,
  },
});

const mockFeed = (feed: () => Promise<unknown>) =>
  jest
    .spyOn(apiClient, 'get')
    .mockImplementation((url: string) =>
      url === '/api/stories/summary' ? Promise.resolve({ data: SUMMARY }) : feed(),
    );

const renderFeed = () => {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter
        initialEntries={['/news']}
        future={{ v7_startTransition: true, v7_relativeSplatPath: true }}
      >
        <FeedPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
};

// Facts and the exposure box are inside the card: the headline opens it.
const openCard = async (headline = STORY.headline): Promise<HTMLElement> => {
  const toggle = await screen.findByRole('button', { name: headline });
  fireEvent.click(toggle);
  return toggle.closest('article') as HTMLElement;
};

describe('FeedPage news list', () => {
  afterEach(() => jest.restoreAllMocks());

  it('shows skeletons while loading', () => {
    mockFeed(() => new Promise(() => {}));
    renderFeed();
    expect(screen.getByLabelText('Loading news')).toBeInTheDocument();
  });

  it('shows an error with a retry button when the API fails', async () => {
    mockFeed(() => Promise.reject(new Error('down')));
    renderFeed();
    expect(await screen.findByText('Could not load the news feed.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
  });

  it('shows an empty state that differs from the error', async () => {
    mockFeed(() => Promise.resolve({ data: page([]) }));
    renderFeed();
    expect(await screen.findByText('No news in this view')).toBeInTheDocument();
    expect(screen.queryByText('Could not load the news feed.')).not.toBeInTheDocument();
  });

  it('shows stories with badges, sourced facts and the exposure box', async () => {
    mockFeed(() => Promise.resolve({ data: page([STORY]) }));
    renderFeed();
    const toggle = await screen.findByRole('button', { name: STORY.headline, expanded: false });
    const closed = within(toggle.closest('article') as HTMLElement);
    expect(closed.getByRole('link', { name: '8.8 High' })).toHaveAttribute('href', STORY.links.nvd);
    expect(closed.getByText('Google Chrome')).toBeInTheDocument();
    expect(
      closed.getByRole('link', { name: 'Affects you: Google Chrome on 26 devices' }),
    ).toHaveAttribute('href', '/news/CVE-2026-125350?exposure=exposed#devices');
    expect(closed.queryByText(STORY.exposure.firstAction)).not.toBeInTheDocument();
    const article = await openCard();
    expect(within(article).getByRole('link', { name: 'Open full story' })).toHaveAttribute(
      'href',
      '/news/CVE-2026-125350',
    );
    expect(within(article).getByText('Exploited now')).toBeInTheDocument();
    const nvdLinks = within(article).getAllByRole('link', { name: 'NVD' });
    expect(nvdLinks.map((nvdLink) => nvdLink.getAttribute('href'))).toEqual([
      STORY.links.nvd,
      STORY.links.nvd,
    ]);
    expect(within(article).getByText(STORY.exposure.firstAction)).toBeInTheDocument();
    expect(
      within(article).getByRole('link', { name: '128 remediated, show devices' }),
    ).toBeInTheDocument();
    expect(
      within(article).getByText(
        'Of 400 devices: 26 have the flaw, 128 are fixed according to the scanner, 151 show no sign of it, 95 unknown (not scanned recently).',
      ),
    ).toBeInTheDocument();
  });

  it('links a public exploit to its source and does not claim there is no fix', async () => {
    const noFix = { ...STORY.severity, fixedVersions: [], hasFix: false };
    const withAdvisory: StoryCard = {
      ...STORY,
      badges: { ...STORY.badges, hasPublicExploit: true },
      severity: noFix,
      links: {
        ...STORY.links,
        exploit: 'https://github.com/projectdiscovery/nuclei-templates/blob/main/x.yaml',
      },
    };
    const withoutAdvisory: StoryCard = {
      ...STORY,
      cveId: 'CVE-2026-1',
      headline: 'Another flaw',
      severity: noFix,
      links: { ...STORY.links, advisory: null },
    };
    mockFeed(() => Promise.resolve({ data: page([withAdvisory, withoutAdvisory]) }));
    renderFeed();
    const firstCard = within(await openCard());
    expect(firstCard.getByRole('link', { name: 'Nuclei template' })).toHaveAttribute(
      'href',
      withAdvisory.links.exploit,
    );
    expect(firstCard.getByText(/Check the vendor advisory/)).toBeInTheDocument();
    expect(firstCard.getByRole('link', { name: 'Vendor advisory' })).toHaveAttribute(
      'href',
      withAdvisory.links.advisory,
    );
    const second = await openCard('Another flaw');
    expect(within(second).getByText(/No fix listed yet/)).toBeInTheDocument();
  });

  it('says that 0 does not mean safe when no scan has checked the flaw', async () => {
    const exposure: StoryCard['exposure'] = {
      ...STORY.exposure,
      level: 'not-checked',
      isInCatalog: false,
      exposedDevices: 0,
      fixedDevices: 0,
    };
    mockFeed(() => Promise.resolve({ data: page([{ ...STORY, exposure }]) }));
    renderFeed();
    expect(await screen.findByRole('link', { name: 'Not scanned yet' })).toBeInTheDocument();
    await openCard();
    expect(
      await screen.findByText(/No scan has checked this flaw yet, so 0 does not mean safe/),
    ).toBeInTheDocument();
  });

  it('names a later change on the closed card, not a first announcement', async () => {
    const changed: StoryCard = {
      ...STORY,
      cveId: 'CVE-2026-2',
      latestEvent: { kind: 'cvss_changed', detail: 'CVSS 6.3 → 5.3' },
    };
    mockFeed(() => Promise.resolve({ data: page([STORY, changed]) }));
    renderFeed();
    expect(await screen.findByText(/CVSS 6\.3 → 5\.3/)).toBeInTheDocument();
    expect(screen.queryByText(/Added to CISA KEV/)).not.toBeInTheDocument();
  });

  it('says how a grouped card was grouped and lists every CVE in it', async () => {
    const member = (cveId: string, isExploited: boolean) => ({
      cveId,
      headline: `${cveId} memory bug`,
      cvssScore: 8.8,
      isExploited,
      nvd: `https://nvd.nist.gov/vuln/detail/${cveId}`,
    });
    const sameFix = [member('CVE-2026-125350', true), member('CVE-2026-125347', false)];
    mockFeed(() => Promise.resolve({ data: page([{ ...STORY, sameFix }]) }));
    renderFeed();
    const card = await openCard('2 Google Chrome vulnerabilities, all fixed in 157.0.8103.50');
    expect(within(card).getByText('Grouped by product and fix release')).toBeInTheDocument();
    const list = within(card).getByRole('list', { name: 'Vulnerabilities in this group' });
    expect(within(list).getByRole('link', { name: 'CVE-2026-125347' })).toHaveAttribute(
      'href',
      'https://nvd.nist.gov/vuln/detail/CVE-2026-125347',
    );
    expect(within(list).getAllByText(/Exploited/)).toHaveLength(1);
  });

  it('shows six fixed versions and counts the rest', async () => {
    const fixedVersions = ['7.1.4', '7.0.8', '6.9.11', '6.8.12', '6.7.11', '6.6.11', '6.5.14'];
    const story: StoryCard = { ...STORY, severity: { ...STORY.severity, fixedVersions } };
    mockFeed(() => Promise.resolve({ data: page([story]) }));
    renderFeed();
    await openCard();
    expect(
      await screen.findByText(/7\.1\.4, 7\.0\.8, 6\.9\.11, 6\.8\.12, 6\.7\.11, 6\.6\.11 \+1 more/),
    ).toBeInTheDocument();
  });

  it('sends combined filters to the API and clears them', async () => {
    const get = mockFeed(() => Promise.resolve({ data: page([STORY]) }));
    renderFeed();
    await screen.findByRole('button', { name: STORY.headline });
    const chips = within(screen.getByRole('group', { name: 'Filter news' }));
    const expectSent = (params: object) =>
      waitFor(() => expect(get).toHaveBeenLastCalledWith('/api/stories', { params }));
    fireEvent.click(chips.getByText('Critical'));
    fireEvent.click(chips.getByText('Public exploit'));
    fireEvent.click(chips.getByText('Affects you'));
    const search = screen.getByLabelText('Search');
    fireEvent.change(search, { target: { value: ' chrome ' } });
    fireEvent.submit(search);
    await expectSent({
      window: '30d',
      filter: 'critical,public-exploit',
      exposure: 'affected',
      search: 'chrome',
      sort: 'exposure',
      page: 1,
    });
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(search).toHaveValue('');
    fireEvent.click(screen.getByRole('button', { name: 'More filters' }));
    fireEvent.change(screen.getByLabelText('Severity'), { target: { value: 'high' } });
    await expectSent({ window: '30d', severity: 'high', sort: 'exposure', page: 1 });
    fireEvent.click(screen.getByRole('button', { name: 'Newest first' }));
    await expectSent({ window: '30d', severity: 'high', sort: 'newest', page: 1 });
  });
});
