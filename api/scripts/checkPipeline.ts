// Runs the whole cycle (extract, find candidates, resolve, verify, write) on fixed publications with
// the real model, NVD, KEV and EPSS, in its own database, and compares the result with the answers.
//   docker compose exec -e OPENAI_API_KEY api npm run check:pipeline   costs about 40 model requests
import pg from 'pg';
import { readFile } from 'node:fs/promises';
import { z } from 'zod';

const casesSchema = z.array(
  z.object({
    name: z.string(),
    accept: z.array(z.union([z.string(), z.array(z.string())])),
    origin: z.string(),
    handle: z.string(),
    record: z.looseObject({ text: z.string(), createdAt: z.string() }),
  }),
);
const usageSchema = z.object({
  usage: z.object({ input_tokens: z.number(), output_tokens: z.number() }),
});

const url = new URL(process.env.DATABASE_URL ?? 'postgresql://app:app@localhost:5432/exposure');
const admin = new pg.Client({ connectionString: url.toString() });
await admin.connect();
await admin.query('DROP DATABASE IF EXISTS exposure_pipeline WITH (FORCE)');
await admin.query('CREATE DATABASE exposure_pipeline');
await admin.end();
url.pathname = '/exposure_pipeline';
process.env.DATABASE_URL = url.toString();
process.env.NEWS_SOURCES = 'bluesky';

const casesText = await readFile(new URL('./pipelineCases.json', import.meta.url), 'utf8');
const cases = casesSchema.parse(JSON.parse(casesText));

// What the model answered before code checked it: the reason for an unexpected result.
const rawAnswers = new Map<string, string>();
// LangChain sends the messages as a list; the user's message (the publication and candidates) is last.
const contentSchema = z.union([z.string(), z.array(z.object({ text: z.string() }))]);
const requestSchema = z.object({
  input: z.array(z.object({ content: contentSchema })),
  text: z.object({ format: z.object({ name: z.string() }) }),
});
const resolveInputSchema = z.object({
  publication: z.object({ text: z.string() }),
  candidates: z.array(z.object({ cve_id: z.string() })),
});
const answerSchema = z.object({
  output: z.array(
    z.object({ content: z.array(z.object({ text: z.string().optional() })).optional() }),
  ),
});
const recordAnswer = (requestBody: unknown, responseBody: unknown): void => {
  // A debugging aid: a request it cannot read is skipped, never failed.
  const request = requestSchema.safeParse(JSON.parse(String(requestBody))).data;
  if (request?.text.format.name !== 'cve_resolution') {
    return;
  }
  const last = request.input.at(-1)?.content ?? '';
  const text = typeof last === 'string' ? last : last.map((part) => part.text).join('');
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return;
  }
  const input = resolveInputSchema.safeParse(parsed).data;
  if (!input) {
    return;
  }
  const { publication, candidates } = input;
  const answer = answerSchema
    .safeParse(responseBody)
    .data?.output.flatMap(({ content }) => content ?? [])[0]?.text;
  const ids = candidates.map((candidate) => candidate.cve_id).join(' ');
  rawAnswers.set(publication.text, `${answer} from ${ids}`);
};

const usage = { requests: 0, input: 0, output: 0 };
const realFetch = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const target = new URL(input instanceof Request ? input.url : String(input));
  if (target.host === 'api.bsky.app') {
    const posts = cases.map(({ name, handle, record }) => ({
      uri: `at://x/app.bsky.feed.post/${name}`,
      author: { handle },
      record,
    }));
    return Response.json({ posts: target.searchParams.get('q') === 'CVE' ? posts : [] });
  }
  const response = await realFetch(input, init);
  if (target.host === 'api.openai.com') {
    usage.requests += 1;
    const json: unknown = await response.clone().json();
    recordAnswer(init?.body, json);
    const body = usageSchema.safeParse(json);
    usage.input += body.data?.usage.input_tokens ?? 0;
    usage.output += body.data?.usage.output_tokens ?? 0;
  }
  return response;
};

const { pool } = await import('../src/libs/db.js');
const { runMigrations } = await import('../src/repositories/migrationRepository.js');
const { refreshNews } = await import('../src/ingestion/refreshJob.js');
const fixture = await readFile(new URL('../test/fixtures/exposure.sql', import.meta.url), 'utf8');
await pool.query(fixture);
await runMigrations();
// Twice: one run stops at its NVD budget, the next one takes the rest.
await refreshNews();
const result = await refreshNews();

const claims = await pool.query(
  `SELECT url, body, is_relevant, cve_ids, vendor, product, vulnerability_type,
          claimed_severity, search_queries, advisory_urls, requires_resolution, resolution_status,
          resolved_cve_ids, resolution_evidence
     FROM publication_claims`,
);
const byName = new Map(claims.rows.map((row) => [row.url.split('/').pop(), row]));
const outcomeOf = (row: pg.QueryResultRow | undefined): string => {
  if (!row) {
    return 'not extracted';
  }
  if (!row.is_relevant) {
    return 'irrelevant';
  }
  return row.resolution_status === 'resolved'
    ? [...row.resolved_cve_ids].sort().join(', ')
    : (row.resolution_status ?? 'not resolved');
};

let passed = 0;
for (const { name, accept, origin } of cases) {
  const row = byName.get(name);
  const outcome = outcomeOf(row);
  const accepted = accept.map((item) => (Array.isArray(item) ? [...item].sort().join(', ') : item));
  const isPassed = accepted.includes(outcome);
  passed += isPassed ? 1 : 0;
  console.log(`\n${isPassed ? 'PASS' : 'FAIL'} ${name} (${origin})`);
  console.log(`  outcome:  ${outcome}\n  accepted: ${accepted.join(' | ')}`);
  if (row) {
    const { resolution_evidence: evidence, body, ...claim } = row;
    console.log(`  claim:    ${JSON.stringify(claim)}`);
    console.log(`  evidence: ${JSON.stringify(evidence)}`);
    console.log(`  answer:   ${rawAnswers.get(body) ?? 'not asked'}`);
  }
}

const stories = await pool.query(
  `SELECT s.cve_id, s.headline, s.summary, s.written_by, s.is_exploited, s.cvss_score, s.kev_added::text,
          (SELECT count(*) FROM story_sources WHERE cve_id = s.cve_id) AS sources
     FROM stories s ORDER BY s.cve_id`,
);
console.log('\nSTORIES');
for (const story of stories.rows) {
  console.log(`  ${JSON.stringify(story)}`);
}
console.log(
  `\n${passed} of ${cases.length} passed; ${JSON.stringify(result)}; ${JSON.stringify(usage)}`,
);
await pool.end();
process.exitCode = passed === cases.length ? 0 : 1;
