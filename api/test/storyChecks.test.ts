import { expect } from 'chai';
import { exploitationStatement, factProblems, findProblems } from '../src/ingestion/storyChecks.js';
import { type WriterFacts, ruleText } from '../src/ingestion/writer.js';

const chrome: WriterFacts = {
  cveId: 'CVE-2026-125350',
  description:
    'Use after free in XML in Google Chrome prior to 157.0.8103.50 allowed a remote attacker to execute arbitrary code inside the sandbox via a crafted HTML page. (Chromium security severity: High)',
  kevName: 'Google Chromium Use-After-Free Vulnerability',
  vendor: 'Google',
  product: 'Chromium',
  kevAdded: '2026-11-10',
  exploitation: 'active',
  fixedVersions: ['157.0.8103.50'],
};
const notExploited: WriterFacts = {
  ...chrome,
  kevName: null,
  kevAdded: null,
  exploitation: 'none',
};

const checksOf = (facts: WriterFacts, headline: string, summary: string): string[] =>
  findProblems(facts, { headline, summary }).map((problem) => problem.check);

describe('story text checks', () => {
  it('passes a text that follows the instructions', () => {
    const checks = checksOf(
      chrome,
      'Chrome XML memory bug lets a web page run code; attackers are exploiting it',
      'Google Chrome before 157.0.8103.50 has a memory bug that lets a crafted web page run code. Attackers are already exploiting it, so update now.',
    );
    expect(checks).to.deep.equal([]);
  });

  it('flags versions, CVE ids, years and months the input does not contain', () => {
    const problems = findProblems(chrome, {
      headline: 'Chrome flaw fixed in 158.0.1 lets pages run code',
      summary: 'Google Chrome is actively exploited since March 2025, as was CVE-2025-1234.',
    });
    expect(problems).to.deep.include({
      check: 'unknown-number',
      detail: '158.0.1, March, 2025, CVE-2025-1234',
    });
  });

  it('flags an exploitation statement that contradicts the input or is missing', () => {
    const headline = 'Chrome XML flaw lets web pages run code';
    expect(checksOf(notExploited, headline, 'Attackers are exploiting it.')).to.include(
      'wrong-exploitation',
    );
    expect(checksOf(chrome, headline, 'It is not known to be exploited.')).to.include(
      'wrong-exploitation',
    );
    expect(checksOf(chrome, headline, 'Update Chrome to 157.0.8103.50.')).to.include(
      'exploitation-unstated',
    );
    expect(checksOf(notExploited, headline, 'Update Chrome to 157.0.8103.50.')).to.deep.equal([]);
    // Unsure readings fall back to the source wording (review round 3, final check).
    for (const denial of [
      'It has not, according to the vendor, been exploited.',
      'It has not, as far as the vendor knows, been exploited in the wild.',
      'Exploitation has not been observed.',
      'Attackers are not yet known to exploit it.',
      'No one has used this flaw in the wild yet.',
    ]) {
      expect(factProblems(chrome, { headline, summary: denial }), denial).to.not.deep.equal([]);
    }
    for (const claim of [
      'There is no patch, and attackers are exploiting it.',
      'Not patched yet, being exploited.',
      'Attackers have exploited this flaw.',
      'Exploitation has been observed.',
      'Hackers are using this flaw to break into servers.',
    ]) {
      expect(checksOf(notExploited, headline, claim), claim).to.include('wrong-exploitation');
    }
    // The live model's wording on the two non-exploited stories (30 Nov).
    const denial = 'It is not reported as exploited in the wild.';
    expect(factProblems(notExploited, { headline, summary: denial })).to.deep.equal([]);
    const unconfirmed = 'It is not confirmed as exploited.';
    expect(factProblems(notExploited, { headline, summary: unconfirmed })).to.deep.equal([]);
  });

  it('reads denials, late negations and capability as such', () => {
    expect(exploitationStatement('The flaw has not been exploited.')).to.equal('not exploited');
    expect(exploitationStatement('There is no sign that it is being exploited.')).to.equal(
      'not exploited',
    );
    expect(exploitationStatement('No fix yet, and attackers are already exploiting it.')).to.equal(
      'exploited',
    );
    expect(exploitationStatement("The flaw hasn't been exploited in attacks.")).to.equal(
      'not exploited',
    );
    expect(exploitationStatement('It isn’t being exploited.')).to.equal('not exploited');
    expect(exploitationStatement("It wasn't patched and is being exploited.")).to.equal(
      'exploited',
    );
    expect(
      exploitationStatement('Attackers don’t need credentials; exploited in the wild.'),
    ).to.equal('exploited');
    expect(exploitationStatement('Hackers can’t be stopped: being exploited now.')).to.equal(
      'exploited',
    );
    for (const denial of [
      'It has not, so far, been exploited.',
      'It hasn’t—so far—been exploited.',
      'It has never, to date, been exploited.',
    ]) {
      expect(exploitationStatement(denial), denial).to.equal('not exploited');
    }
    expect(
      exploitationStatement(
        'Successful exploitation lets an attacker run code; it could be exploited.',
      ),
    ).to.equal(null);
  });

  it('flags a long headline without the product, a long summary, CVSS and jargon', () => {
    const problems = findProblems(chrome, {
      headline:
        'A critical use-after-free vulnerability in the XML component allows remote code execution in the sandbox',
      summary: 'It has a CVSS score of 8.8. It is exploited in the wild. Update now.',
    });
    expect(problems.map((problem) => problem.check)).to.have.members([
      'unknown-number',
      'unknown-name',
      'jargon',
      'product-missing',
      'headline-too-long',
      'summary-too-long',
      'cvss',
    ]);
    expect(problems).to.deep.include({ check: 'jargon', detail: 'use-after-free' });
  });

  it('flags a text that calls a fixed version affected', () => {
    const headline = 'Drupal Core flaw lets attackers reach restricted areas';
    const drupal: WriterFacts = {
      ...chrome,
      description: 'Drupal core versions: from 0.0.0 to 10.6.23, from 11.0.0 to 11.3.23.',
      vendor: 'Drupal',
      product: 'Core',
      fixedVersions: ['core 11.3.23', '10.6.23'],
    };
    const checks = (versions: string): string[] =>
      checksOf(drupal, headline, `Drupal Core ${versions}; it is exploited in the wild.`);
    // The live model's wording on CVE-2026-136716 (1 Dec), and other inclusive forms.
    for (const versions of [
      'versions up to 10.6.23, and 11.3.23 are affected',
      'through 11.3.23 is affected',
      'up to and including 10.6.23 is affected',
      '10.6.23 and earlier is affected',
    ]) {
      expect(checks(versions), versions).to.include('fixed-as-affected');
    }
    for (const versions of ['before 10.6.23 is affected', 'is fixed: update to 11.3.23']) {
      expect(checks(versions), versions).to.not.include('fixed-as-affected');
    }
  });

  it('flags names in the summary that the input does not contain', () => {
    const problems = findProblems(chrome, {
      headline: 'Chrome XML flaw lets web pages run code',
      summary: 'Google Chrome and Microsoft Edge are affected, and attackers are exploiting it.',
    });
    expect(problems).to.deep.equal([{ check: 'unknown-name', detail: 'Microsoft, Edge' }]);
  });

  it('scores the source wording that the page shows without a key', () => {
    const checks = findProblems(chrome, ruleText(chrome)).map((problem) => problem.check);
    expect(checks).to.have.members(['jargon', 'exploitation-unstated', 'component-missing']);
  });

  it('flags a headline that does not tell the flaw apart from others in the product', () => {
    const firefox: WriterFacts = {
      ...notExploited,
      description:
        'Use-after-free in the JavaScript Engine component. This vulnerability affects Firefox < 160.',
      vendor: 'Mozilla',
      product: 'Firefox',
    };
    const vague = 'Chrome flaw lets attackers run code outside the sandbox';
    expect(checksOf(notExploited, vague, 'x')).to.include('component-missing');
    expect(
      checksOf(notExploited, 'Chrome XML memory bug lets a page run code', 'x'),
    ).not.to.include('component-missing');
    expect(checksOf(firefox, 'Firefox flaw lets a page run code', 'x')).to.include(
      'component-missing',
    );
    expect(
      checksOf(firefox, 'Firefox JavaScript engine memory bug lets a page run code', 'x'),
    ).not.to.include('component-missing');
  });
});
