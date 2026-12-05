import { expect } from 'chai';
import { groupByFix } from '../src/services/fixGroups.js';

const card = (
  cveId: string,
  productName: string | null,
  fix: string[],
  cvss = 9.6,
  isExploited = false,
) => ({
  cveId,
  headline: `${cveId} headline`,
  productName,
  badges: { isExploited },
  severity: { cvssScore: cvss, fixedVersions: fix },
  exposure: { exposedDevices: 1 },
  links: { nvd: `https://nvd.nist.gov/vuln/detail/${cveId}` },
});

describe('groupByFix', () => {
  it('folds stories of one product and fixing release into one card, riskiest first', () => {
    const groups = groupByFix([
      card('CVE-1', 'Google Chrome', ['157.0.8103.78'], 8.8),
      card('CVE-2', 'Mozilla Firefox', ['160']),
      card('CVE-3', 'Google Chrome', ['157.0.8103.78'], 9.6, true),
      card('CVE-4', 'Google Chrome', ['157.0.8103.38']),
      card('CVE-5', null, ['1.0']),
      card('CVE-6', null, ['1.0']),
      card('CVE-7', 'Git', []),
    ]);
    expect(groups.map((group) => group.cveId)).to.deep.equal([
      'CVE-3',
      'CVE-2',
      'CVE-4',
      'CVE-5',
      'CVE-6',
      'CVE-7',
    ]);
    expect(groups[0]?.sameFix.map((member) => member.cveId)).to.deep.equal(['CVE-3', 'CVE-1']);
    expect(groups[0]?.sameFix[0]).to.include({ isExploited: true, cvssScore: 9.6 });
    expect(groups.slice(1).every((group) => group.sameFix.length === 0)).to.equal(true);
  });
});
