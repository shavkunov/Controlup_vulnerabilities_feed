// Captures the story writer's input for every stored story, built as the refresh job builds it
// (NVD record + CISA KEV entry), into storyWriterCases.json. Run inside the stack:
//   docker compose exec api npx tsx scripts/captureStoryWriterCases.ts
import { writeFile } from 'node:fs/promises';
import { toFacts } from '../src/ingestion/facts.js';
import { sleep } from '../src/ingestion/http.js';
import { fetchKev, fetchNvd } from '../src/ingestion/primary.js';
import { nvdDelayMs } from '../src/ingestion/refreshJob.js';
import type { WriterFacts } from '../src/ingestion/writer.js';
import { pool } from '../src/libs/db.js';
import { listWindowCveIds } from '../src/repositories/storyWriteRepository.js';

const OUT = new URL('./storyWriterCases.json', import.meta.url);

const storedIds = await listWindowCveIds(new Date(0));
const kevEntries = await fetchKev();
const kevByCve = new Map(kevEntries.map((entry) => [entry.cveID, entry]));
const cases: WriterFacts[] = [];

for (const [index, cveId] of storedIds.sort().entries()) {
  if (index > 0) {
    await sleep(nvdDelayMs());
  }
  try {
    const nvd = await fetchNvd(cveId);
    if (!nvd) {
      process.stderr.write(`${cveId}: not in NVD, skipped\n`);
      continue;
    }
    const facts = toFacts(nvd, kevByCve.get(cveId), undefined, undefined);
    cases.push({
      cveId: facts.cveId,
      description: facts.description,
      kevName: facts.kevName,
      vendor: facts.vendor,
      product: facts.product,
      kevAdded: facts.kevAdded,
      exploitation: facts.exploitation,
      fixedVersions: facts.fixedVersions,
    });
  } catch (error) {
    process.stderr.write(`${cveId}: ${String(error)}, skipped\n`);
  }
}

const capture = {
  capturedAt: new Date().toISOString().slice(0, 10),
  source: 'NVD API 2.0 and the CISA KEV feed, for every story stored on that date',
  cases,
};
// One case per line keeps the file short (the repository limits files to 500 lines).
const caseLines = capture.cases.map((item) => `    ${JSON.stringify(item)}`).join(',\n');
const header = `"capturedAt": ${JSON.stringify(capture.capturedAt)},\n  "source": ${JSON.stringify(capture.source)}`;
await writeFile(OUT, `{\n  ${header},\n  "cases": [\n${caseLines}\n  ]\n}\n`);
process.stdout.write(`${cases.length} of ${storedIds.length} stories written to ${OUT.pathname}\n`);
await pool.end();
