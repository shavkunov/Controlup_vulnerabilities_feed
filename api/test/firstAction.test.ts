import { expect } from 'chai';
import type { StoryRow } from '../src/repositories/storyReadRepository.js';
import { type Exposure, firstAction, fullProductName } from '../src/services/storyService.js';

describe('product name', () => {
  it('does not repeat the vendor', () => {
    const name = (vendor: string | null, product: string | null) =>
      fullProductName({ vendor, product });
    expect(name('TYPO3', 'TYPO3 CMS')).to.equal('TYPO3 CMS');
    expect(name('WP Media', 'WP Rocket')).to.equal('WP Rocket');
    expect(name('Google', 'Chromium')).to.equal('Google Chromium');
    expect(name(null, 'GeoServer')).to.equal('GeoServer');
    expect(name('', '')).to.equal(null);
    expect(name(null, null)).to.equal(null);
  });
});

describe('first action', () => {
  const exposure: Exposure = {
    cveId: 'CVE-2026-1',
    totalDevices: 5,
    exposedDevices: 3,
    fixedDevices: 0,
    unknownDevices: 0,
    exposedApplications: 1,
    remediableDevices: 0,
    topApplication: 'MiCollab',
    topApplicationDevices: 3,
    isInCatalog: true,
    possibleDevices: 0,
    possibleApplications: [],
  };
  const row = (advisoryUrl: string | null) =>
    ({
      fixedVersions: [],
      patchUrl: null,
      advisoryUrl,
      vendor: 'Mitel',
      product: 'MiCollab',
    }) as Pick<
      StoryRow,
      'fixedVersions' | 'patchUrl' | 'advisoryUrl' | 'vendor' | 'product'
    > as StoryRow;

  it('points to the vendor advisory when no fixed version is known', () => {
    expect(firstAction(row('https://vendor.test/advisory'), exposure)).to.equal(
      "Check the vendor advisory: apply the vendor's fix or mitigation on 3 devices running MiCollab",
    );
    expect(firstAction(row(null), exposure)).to.equal(
      "No fix listed yet: apply the vendor's fix or mitigation on 3 devices running MiCollab",
    );
  });
});
