import { render, screen } from '@testing-library/react';
import type { StoryEvent } from '../api/types';
import { reportedBy } from '../format';
import { StoryTimeline } from './StoryTimeline';

const EVENT: StoryEvent = {
  kind: 'cvss_changed',
  detail: 'CVSS increased: 8.1 → 9.8',
  oldValue: '8.1 (CVSS 3.1)',
  newValue: '9.8 (CVSS 3.1)',
  sourceUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2026-1111',
  occurredAt: '2026-11-29T12:00:00.000Z',
  detectedAt: '2026-11-29T12:30:00.000Z',
};

it('shows what changed, when and who said so', () => {
  render(
    <StoryTimeline
      events={[
        EVENT,
        {
          ...EVENT,
          kind: 'kev_added',
          detail: 'Added to CISA KEV',
          sourceUrl: 'https://www.cisa.gov/kev',
          occurredAt: '2026-11-27T00:00:00.000Z',
        },
        {
          ...EVENT,
          kind: 'fix_changed',
          detail: 'Fixed versions changed to 2.0',
          oldValue: '1.5',
        },
        {
          ...EVENT,
          kind: 'exploit_published',
          detail: 'Nuclei template available',
          sourceUrl: 'https://github.com/projectdiscovery/nuclei-templates/blob/main/x.yaml',
          detectedAt: EVENT.occurredAt,
        },
      ]}
    />,
  );
  const [rating, kev, fix, template] = screen.getAllByRole('listitem');
  expect(rating).toHaveTextContent(/8\.1 → 9\.8.*29 Nov 2026, 12:00 UTC · NVD/);
  expect(rating).not.toHaveTextContent('noticed');
  expect(kev).toHaveTextContent(/27 Nov 2026 · CISA .*noticed 29 Nov 2026, 12:30 UTC/);
  expect(template).toHaveTextContent(/Noticed 29 Nov 2026, 12:00 UTC · Nuclei/);
  expect(fix).toHaveTextContent('Before: 1.5');
});

it('counts publications apart from sources', () => {
  expect(reportedBy({ sourceCount: 3, publicationCount: 23 })).toBe('3 sources (23 publications)');
  expect(reportedBy({ sourceCount: 1, publicationCount: 1 })).toBe('1 source');
});
