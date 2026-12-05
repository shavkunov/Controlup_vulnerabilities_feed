const UNITS: [Intl.RelativeTimeFormatUnit, number][] = [
  ['year', 365 * 86_400_000],
  ['month', 30 * 86_400_000],
  ['day', 86_400_000],
  ['hour', 3_600_000],
  ['minute', 60_000],
];

const relative = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });

export const timeAgo = (iso: string, now = Date.now()): string => {
  const elapsed = new Date(iso).getTime() - now;
  for (const [unit, size] of UNITS) {
    if (Math.abs(elapsed) >= size) {
      return relative.format(Math.round(elapsed / size), unit);
    }
  }
  return 'just now';
};

export const formatDate = (iso: string): string =>
  new Date(iso).toLocaleString('en-GB', {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    timeZone: 'UTC',
    timeZoneName: 'short',
  });

export const percent = (value: number): string => `${(value * 100).toFixed(value < 0.1 ? 1 : 0)}%`;

export const plural = (count: number, noun: string): string =>
  `${count.toLocaleString('en')} ${noun}${count === 1 ? '' : 's'}`;

export const reportedBy = (story: { sourceCount: number; publicationCount: number }): string => {
  const sources = plural(story.sourceCount, 'source');
  return story.publicationCount > story.sourceCount
    ? `${sources} (${plural(story.publicationCount, 'publication')})`
    : sources;
};

// Dates without a time (CISA KEV) are stored as midnight UTC: show the day only.
export const formatEventDate = (iso: string): string =>
  iso.endsWith('T00:00:00.000Z')
    ? new Date(iso).toLocaleDateString('en-GB', {
        day: 'numeric',
        month: 'short',
        year: 'numeric',
        timeZone: 'UTC',
      })
    : formatDate(iso);

const PUBLISHERS: [string, string][] = [
  ['https://nvd.nist.gov/', 'NVD'],
  ['https://www.cisa.gov/', 'CISA'],
  ['https://github.com/rapid7/metasploit-framework/', 'Metasploit'],
  ['https://github.com/projectdiscovery/nuclei-templates/', 'Nuclei'],
];

export const publisherOf = (url: string): string =>
  PUBLISHERS.find(([prefix]) => url.startsWith(prefix))?.[1] ??
  new URL(url).hostname.replace(/^www\./, '');
