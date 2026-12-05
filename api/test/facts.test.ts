import { expect } from 'chai';
import { toFacts } from '../src/ingestion/facts.js';
import type { KevEntry, NvdCve } from '../src/ingestion/primary.js';
import { chromeKev, chromeNvd, fixture, recordFacts } from './ingestion.test.js';

describe('fixed versions and advisory links', () => {
  it('reads fixed versions from CNA branches and skips git commit ranges', () => {
    const kernel = toFacts(
      JSON.parse(fixture('nvd-CVE-2026-99362.json')).vulnerabilities[0].cve,
      undefined,
      undefined,
      undefined,
    );
    expect(kernel.fixedVersions).to.include('5.10.275');
    expect(kernel.fixedVersions.every((version) => !/^[0-9a-f]{40}$/.test(version))).to.equal(true);
  });

  it('reads fixed versions from range strings such as "< 2.27.7"', () => {
    expect(recordFacts('CVE-2026-129243').fixedVersions).to.deep.equal([
      '3.0.2',
      '2.28.6',
      '2.27.7',
    ]);
  });

  it('does not call a version fixed when NVD lists it as vulnerable', () => {
    expect(recordFacts('CVE-2026-123158').fixedVersions).to.deep.equal(['10.6p2']);
    // Danfoss says "< 3.3"; NVD's analysis says up to and including 3.3.
    expect(recordFacts('CVE-2023-25914').fixedVersions).to.deep.equal([]);
  });

  it('reads where a range turns unaffected and names the package of each line', () => {
    expect(recordFacts('CVE-2026-124286').fixedVersions).to.deep.equal([
      'otp 29.0.3',
      'otp 28.5.0.9',
      'otp 27.3.4.14',
      'ssl 11.7.3',
      'ssl 11.6.0.8',
      'ssl 11.2.12.10',
    ]);
  });

  it('shows no fixed version for an entry that mixes unnamed version lines', () => {
    // One "geoserver" entry holds GeoServer (< 2.27.7 …) and GeoTools (< 33.7 …) ranges.
    expect(recordFacts('CVE-2026-120705').fixedVersions).to.deep.equal([]);
  });

  it('does not let a pre-release CPE mark the release as vulnerable', () => {
    const kernel: NvdCve = {
      ...chromeNvd(),
      affected: [
        {
          affectedData: [
            {
              product: 'Linux',
              versions: [{ version: '6.15', lessThanOrEqual: '*', status: 'unaffected' }],
            },
          ],
        },
      ],
      configurations: [
        {
          nodes: [
            {
              cpeMatch: [
                {
                  criteria: 'cpe:2.3:o:linux:linux_kernel:6.15:rc1:*:*:*:*:*:*',
                  vulnerable: true,
                },
              ],
            },
          ],
        },
      ],
    };
    expect(toFacts(kernel, undefined, undefined, undefined).fixedVersions).to.deep.equal(['6.15']);
    // An update that is not a pre-release is part of the vulnerable version: 10.6p1 is not a fix.
    const openssh: NvdCve = {
      ...kernel,
      affected: [
        {
          affectedData: [
            {
              product: 'OpenSSH',
              versions: [{ version: '0', lessThan: '10.6p1', status: 'affected' }],
            },
          ],
        },
      ],
      configurations: [
        {
          nodes: [
            {
              cpeMatch: [
                { criteria: 'cpe:2.3:a:openbsd:openssh:10.6:p1:*:*:*:*:*:*', vulnerable: true },
              ],
            },
          ],
        },
      ],
    };
    expect(toFacts(openssh, undefined, undefined, undefined).fixedVersions).to.deep.equal([]);
  });

  it('keeps the fixed version of every branch, newest first', () => {
    const versions = recordFacts('CVE-2026-119977').fixedVersions;
    expect(versions).to.have.length(25);
    expect(versions.slice(0, 2)).to.deep.equal(['7.1.4', '7.0.8']);
    expect(versions.at(-1)).to.equal('4.7.39');
  });

  it('names the product of each fixed version when the fixes span several products', () => {
    // Apple gives each branch of a product as "unspecified, lessThan …".
    const fix = (product: string, ...branches: string[]) => ({
      vendor: 'Apple',
      product,
      versions: branches.map((lessThan) => ({
        version: 'unspecified',
        lessThan,
        status: 'affected',
        versionType: 'custom',
      })),
    });
    const apple: NvdCve = {
      ...chromeNvd(),
      configurations: [],
      affected: [{ affectedData: [fix('Safari', '17.5'), fix('iOS', '17.5', '16.7.8')] }],
    };
    expect(toFacts(apple, undefined, undefined, undefined).fixedVersions).to.deep.equal([
      'iOS 17.5',
      'iOS 16.7.8',
      'Safari 17.5',
    ]);
  });

  it('takes the vendor advisory from the KEV notes when NVD has not tagged one', () => {
    const kev: KevEntry = {
      ...chromeKev(),
      notes:
        'https://vendor.test/advisory ; BOD 26-04: https://www.cisa.gov/bod ; https://nvd.nist.gov/vuln/detail/CVE-2026-125350',
    };
    const facts = toFacts({ ...chromeNvd(), references: [] }, kev, undefined, undefined);
    expect(facts.advisoryUrl).to.equal('https://vendor.test/advisory');
  });
});
