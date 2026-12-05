import { type Server, createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { expect } from 'chai';
import type { StoryFacts } from '../src/ingestion/facts.js';
import type { NvdCve } from '../src/ingestion/primary.js';
import {
  type Claims,
  createDocumentVerifier,
  hasVendorEvent,
  pageText,
  primaryFacts,
  vendorDocumentUrls,
  verifyCve,
} from '../src/ingestion/verifier.js';
import { pool } from '../src/libs/db.js';
import { findFacts } from '../src/repositories/factRepository.js';
import { startOpenAiStub, userInput } from './openaiStub.js';

const NOW = new Date('2026-12-02T18:00:00Z');
const CVE = 'CVE-2026-12345';
const ADVISORY_HTML = `<html><script>ignore("We are aware of active exploitation")</script>
  <h1>FG-IR-26-001</h1><p>Fortinet is aware of an instance where this vulnerability was exploited in
  the wild. Upgrade to FortiOS 7.4.9.</p></html>`;

const factsOf = (overrides: Partial<StoryFacts> = {}): StoryFacts => ({
  cveId: CVE,
  description: 'An authentication bypass in Fortinet FortiOS.',
  kevName: null,
  vendor: 'Fortinet',
  product: 'FortiOS',
  publishedAt: new Date('2026-12-01T00:00:00Z'),
  cvssScore: 9.8,
  cvssVersion: '3.1',
  epssScore: null,
  epssPercentile: null,
  exploitation: null,
  kevAdded: null,
  isRansomware: false,
  fixedVersions: [],
  advisoryUrl: null,
  patchUrl: null,
  exploitUrl: null,
  artifacts: [],
  ...overrides,
});

const nvdOf = (references: NvdCve['references']): NvdCve => ({
  id: CVE,
  published: '2026-12-01T00:00:00.000',
  descriptions: [{ lang: 'en', value: 'An authentication bypass in Fortinet FortiOS.' }],
  references,
});

// The post from the task: "A new critical FortiOS vulnerability is actively exploited. A public PoC
// has been released."
const postClaims = (advisoryUrls: string[] = []): Claims => ({
  facts: new Set(['active_exploitation', 'public_poc']),
  severity: 'critical',
  advisoryUrls,
});

const serve = async (html: string) => {
  const server: Server = createServer((_req, res) => res.end(html));
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return { url: `http://127.0.0.1:${port}/psirt/FG-IR-26-001`, close: () => server.close() };
};

describe('verify_claims', () => {
  beforeEach(async () => {
    await pool.query('TRUNCATE cve_facts');
  });

  it('records facts of the structured sources whether or not anyone claimed them', () => {
    const facts = factsOf({ kevAdded: '2026-12-01', fixedVersions: ['7.4.9'] });
    expect(
      primaryFacts(facts).map(({ factType, value, evidence }) => [factType, value, evidence]),
    ).to.deep.equal([
      ['severity', 'critical', 'CVSS 3.1 base score 9.8'],
      ['active_exploitation', 'true', 'CISA KEV: added 2026-12-01'],
      ['fix_available', 'true', 'Fixed in 7.4.9'],
    ]);
  });

  it('reads the vendor document from NVD, and a post link only on the same host', () => {
    const nvd = nvdOf([
      { url: 'https://fortiguard.fortinet.com/psirt/FG-IR-26-001', tags: ['Vendor Advisory'] },
      { url: 'https://nvd.nist.gov/vuln/detail/x', tags: ['Vendor Advisory'] },
      { url: 'https://github.com/someone/poc', tags: ['Exploit'] },
    ]);
    const urls = vendorDocumentUrls(factsOf(), nvd, [
      'https://fortiguard.fortinet.com/psirt/FG-IR-26-002',
      'https://github.com/someone/poc',
      'https://fortinet-advisories.example/FG-IR-26-001',
    ]);
    expect(urls).to.deep.equal([
      'https://fortiguard.fortinet.com/psirt/FG-IR-26-001',
      'https://fortiguard.fortinet.com/psirt/FG-IR-26-002',
    ]);
  });

  it('keeps a quote only when it is in the vendor document, and saves every fact', async () => {
    const page = await serve(ADVISORY_HTML);
    const stub = await startOpenAiStub({
      findings: [
        {
          fact_type: 'active_exploitation',
          is_confirmed: true,
          quote: 'aware of an instance where this vulnerability was exploited in the wild',
        },
        { fact_type: 'public_poc', is_confirmed: true, quote: 'A public PoC has been released' },
      ],
    });
    try {
      const verifyDocument = createDocumentVerifier({ apiKey: 'k', model: 'm', ...stub });
      const facts = factsOf();
      const nvd = nvdOf([{ url: page.url, tags: ['Vendor Advisory'] }]);
      const cveFacts = await verifyCve({
        facts,
        nvd,
        claims: postClaims(),
        verifyDocument,
        now: NOW,
      });
      const input = JSON.parse(userInput(stub.requests[0]));
      expect(input.claims).to.deep.equal(['active_exploitation', 'public_poc']);
      expect(input.document).not.to.include('ignore(');
      expect(hasVendorEvent(facts, cveFacts, NOW)).to.equal(true);
    } finally {
      page.close();
      stub.close();
    }
    const stored = await findFacts(CVE);
    expect(
      stored.map(({ factType, status, isClaimed }) => [factType, status, isClaimed]),
    ).to.deep.equal([
      ['severity', 'verified', true],
      ['active_exploitation', 'verified', true],
      ['public_poc', 'unverified', true],
    ]);
    expect(stored[1]).to.include({
      evidence: 'aware of an instance where this vulnerability was exploited in the wild',
    });
  });

  it('asks no model when the structured sources settle every claim, and no fact is news then', async () => {
    const facts = factsOf({
      kevAdded: '2026-12-01',
      artifacts: [{ kind: 'nuclei', url: 'https://github.com/t', title: 'template' }],
    });
    let calls = 0;
    const verifyDocument = async () => {
      calls += 1;
      return [];
    };
    const nvd = nvdOf([{ url: 'https://vendor.test/a', tags: ['Vendor Advisory'] }]);
    await verifyCve({ facts, nvd, claims: postClaims(), verifyDocument, now: NOW });
    expect(calls).to.equal(0);
    const old = factsOf({ publishedAt: new Date('2026-09-01T00:00:00Z') });
    expect(
      hasVendorEvent(
        old,
        primaryFacts(facts).map((fact) => ({ ...fact, isClaimed: true })),
        NOW,
      ),
    ).to.equal(false);
  });

  it('reads page text without markup', () => {
    expect(pageText('<p>Fixed&nbsp;in <b>7.4.9</b></p><style>p{}</style>')).to.equal(
      'Fixed in 7.4.9',
    );
  });
});
