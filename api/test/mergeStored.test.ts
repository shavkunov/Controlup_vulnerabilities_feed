import { expect } from 'chai';
import { mergeStored } from '../src/ingestion/resolver.js';
import type { Publication } from '../src/repositories/claimRepository.js';
import { claim, signal } from './extractor.test.js';

describe('signals after resolution', () => {
  const publication = (name: string, overrides: Partial<Publication>): Publication => ({
    signal: signal(name),
    claim: claim(),
    isRelevant: true,
    status: null,
    resolvedCveIds: [],
    checkedAt: null,
    ...overrides,
  });

  it('counts only what the model read: its ids, resolved ids, never an unread post', () => {
    const kev = signal('kev', { source: 'cisa-kev', cveIds: ['CVE-2026-7'] });
    const collected = [kev, ...['unread', 'read'].map((name) => signal(name, { cveIds: [] }))];
    const merged = mergeStored(collected, [
      publication('read', {}),
      publication('noise', { isRelevant: false }),
      publication('pending', { status: 'pending_verification' }),
      publication('resolved', { status: 'resolved', resolvedCveIds: ['CVE-2026-2'] }),
      publication('unlisted', { status: 'resolved', resolvedCveIds: ['CVE-2026-3'] }),
    ]);
    expect(merged.map(({ url, cveIds }) => [url.split('/').pop(), cveIds])).to.deep.equal([
      ['kev', ['CVE-2026-7']],
      ['read', ['CVE-2026-1111']],
      ['resolved', ['CVE-2026-2']],
      ['unlisted', ['CVE-2026-3']],
    ]);
  });
});
