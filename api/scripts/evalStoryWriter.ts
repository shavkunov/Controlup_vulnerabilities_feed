// Scores the story writer against its own instructions on fixed inputs (storyWriterCases.json).
//   docker compose exec api npm run eval:writer            pseudo-requests: no key, no cost
//   docker compose exec api npm run eval:writer -- --live  the real model: OPENAI_API_KEY, costs credits
// Options: --model <id> (default OPENAI_MODEL), --effort none|low|medium|high, --out <report.md>,
//   --limit <n> (only the first n stories: one model request each), --cve <id> (repeatable: only these)
import { readFile, writeFile } from 'node:fs/promises';
import { type Server, createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { parseArgs } from 'node:util';
import { z } from 'zod';
import {
  type StoryText,
  type WriterFacts,
  createStoryWriter,
  isReportedExploited,
  ruleText,
} from '../src/ingestion/writer.js';
import { env } from '../src/libs/env.js';
import {
  CHECKS,
  type CheckName,
  type Problem,
  findProblems,
} from '../src/ingestion/storyChecks.js';

const CASES_FILE = new URL('./storyWriterCases.json', import.meta.url);
const KIND_LABELS = { fact: 'wrong fact', read: 'read it', style: 'style' } as const;

const casesSchema = z.object({
  capturedAt: z.string(),
  source: z.string(),
  cases: z.array(
    z.object({
      cveId: z.string(),
      description: z.string(),
      kevName: z.string().nullable(),
      vendor: z.string().nullable(),
      product: z.string().nullable(),
      kevAdded: z.string().nullable(),
      exploitation: z.enum(['none', 'poc', 'active']).nullable(),
      fixedVersions: z.array(z.string()),
    }),
  ),
});
const effortSchema = z.enum(['none', 'low', 'medium', 'high']);

type Row = { facts: WriterFacts; text: StoryText; seconds: number; problems: Problem[] };

// Pseudo-requests: answers like the Responses API with the source wording, so a run exercises the
// request, parsing and report without a key. Its "Model" column is the rule text, not a model.
const startPseudoModel = async (byCve: Map<string, WriterFacts>): Promise<Server> => {
  const server = createServer((request, response) => {
    let body = '';
    request.on('data', (chunk) => (body += chunk));
    request.on('end', () => {
      // LangChain sends the messages as a list; the user's message (the facts as JSON) is last.
      const { input } = JSON.parse(body) as { input: { content: string | { text: string }[] }[] };
      const last = input.at(-1)?.content ?? '';
      const text = typeof last === 'string' ? last : last.map((part) => part.text).join('');
      const { cve } = JSON.parse(text) as { cve: string };
      const facts = byCve.get(cve);
      const written = facts ? ruleText(facts) : { headline: '', summary: '' };
      const content = { headline: written.headline, summary: written.summary };
      response.setHeader('content-type', 'application/json');
      response.end(
        JSON.stringify({
          id: 'resp_pseudo',
          object: 'response',
          status: 'completed',
          model: 'pseudo',
          output: [
            {
              id: 'msg_pseudo',
              type: 'message',
              role: 'assistant',
              content: [{ type: 'output_text', text: JSON.stringify(content), annotations: [] }],
            },
          ],
        }),
      );
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return server;
};

const storiesWith = (problemLists: Problem[][], check: CheckName): number =>
  problemLists.filter((problems) => problems.some((problem) => problem.check === check)).length;

const formatSeconds = (values: number[], pick: 'median' | 'max'): string => {
  const sorted = [...values].sort((left, right) => left - right);
  const value = pick === 'max' ? sorted.at(-1) : sorted[Math.floor(sorted.length / 2)];
  return `${(value ?? 0).toFixed(1)} s`;
};

// NVD text can hold HTML (XSS advisories); keep it from rendering in a Markdown viewer.
const plain = (text: string): string => text.replace(/</g, '&lt;');

const report = (rows: Row[], mode: string, capture: z.infer<typeof casesSchema>): string => {
  const written = rows.filter((row) => row.text.writtenBy === 'ai');
  const modelProblems = written.map((row) => row.problems);
  const ruleProblems = rows.map((row) => findProblems(row.facts, ruleText(row.facts)));
  const table = Object.entries(CHECKS).map(
    ([check, { kind, label }]) =>
      `| ${label} | ${KIND_LABELS[kind]} | ${storiesWith(modelProblems, check as CheckName)} | ${storiesWith(ruleProblems, check as CheckName)} |`,
  );
  const texts = rows.flatMap(({ facts, text, problems }) => [
    `### ${facts.cveId} · ${plain(`${facts.vendor ?? '-'} ${facts.product ?? '-'}`)} · ${isReportedExploited(facts) ? 'exploited' : 'not reported exploited'}`,
    '',
    text.writtenBy === 'ai' ? `**${plain(text.headline)}**` : '_Fell back to the source wording._',
    '',
    ...(text.writtenBy === 'ai' ? [plain(text.summary), ''] : []),
    `- Problems: ${problems.map((problem) => `${problem.check} (${plain(problem.detail)})`).join('; ') || 'none'}`,
    `- Source headline: ${plain(ruleText(facts).headline)}`,
    '',
  ]);
  const times = rows.map((row) => row.seconds);
  return [
    '# Story writer eval',
    '',
    `- Mode: ${mode}`,
    `- Run: ${new Date().toISOString()}`,
    `- Inputs: ${rows.length} stories from scripts/storyWriterCases.json (${capture.source}; captured ${capture.capturedAt})`,
    `- Written by the model: ${written.length} of ${rows.length}; the rest fell back to the source wording (error, refusal or no parsed answer).`,
    `- Time per story: median ${formatSeconds(times, 'median')}, max ${formatSeconds(times, 'max')}.`,
    '',
    `Stories with each problem: model texts out of ${written.length}, source wording (what the page shows without a key) out of ${rows.length}. The refresh job replaces a model text with a "wrong fact" hit by the source wording, so that row is also how often the page would not show the model's text.`,
    '',
    '| Check | Kind | Model | Source wording |',
    '|---|---|---|---|',
    ...table,
    '',
    '## Texts',
    '',
    ...texts,
  ].join('\n');
};

const { values: options } = parseArgs({
  options: {
    live: { type: 'boolean', default: false },
    model: { type: 'string', default: env.OPENAI_MODEL },
    effort: { type: 'string', default: 'none' },
    out: { type: 'string' },
    limit: { type: 'string' },
    cve: { type: 'string', multiple: true },
  },
});
const effort = effortSchema.parse(options.effort);
if (options.live && !env.OPENAI_API_KEY) {
  process.stderr.write(
    '--live needs OPENAI_API_KEY; without it the writer only returns rule text.\n',
  );
  process.exit(1);
}

const casesText = await readFile(CASES_FILE, 'utf8');
const parsed = casesSchema.parse(JSON.parse(casesText));
const limit = options.limit ? z.coerce.number().int().positive().parse(options.limit) : undefined;
const chosen = parsed.cases.filter((item) => !options.cve || options.cve.includes(item.cveId));
const capture = { ...parsed, cases: chosen.slice(0, limit) };
const pseudo = options.live
  ? null
  : await startPseudoModel(new Map(capture.cases.map((facts) => [facts.cveId, facts])));
const writer = createStoryWriter({
  apiKey: pseudo ? 'pseudo-key' : env.OPENAI_API_KEY,
  baseURL: pseudo ? `http://127.0.0.1:${(pseudo.address() as AddressInfo).port}` : undefined,
  model: options.model,
  effort,
});

const rows: Row[] = [];
for (const facts of capture.cases) {
  const started = performance.now();
  const text = await writer(facts);
  const elapsed = (performance.now() - started) / 1000;
  const problems = text.writtenBy === 'ai' ? findProblems(facts, text) : [];
  rows.push({ facts, text, seconds: elapsed, problems });
}
pseudo?.close();

const mode = pseudo
  ? 'pseudo-requests: a local fake server answers with the source wording, so the "Model" column repeats the rule text. It checks the plumbing, not a model.'
  : `live: ${options.model}, reasoning effort ${effort}`;
const markdown = `${report(rows, mode, capture)}\n`;
if (options.out) {
  await writeFile(options.out, markdown);
  process.stdout.write(`Report written to ${options.out}\n`);
} else {
  process.stdout.write(markdown);
}
