import { Router } from 'express';
import { z } from 'zod';
import { SOURCE_LABELS, type SourceName } from '../ingestion/signals.js';
import { parseInput } from '../libs/errors.js';
import { paginationShape } from '../libs/pagination.js';
import { FIX_STATES, SEVERITIES, STORY_FILTERS } from '../repositories/storyReadRepository.js';
import {
  EXPOSURE_LEVELS,
  FEED_SORTS,
  FEED_WINDOWS,
  type FeedWindow,
  getFeed,
  getStoryDetail,
  getStoryDevices,
  getWeekSummary,
} from '../services/storyService.js';

const sources = Object.keys(SOURCE_LABELS) as [SourceName, ...SourceName[]];
const windows = Object.keys(FEED_WINDOWS) as [FeedWindow, ...FeedWindow[]];

const feedQuery = z.strictObject({
  ...paginationShape,
  window: z.enum(windows).default('7d'),
  filter: z
    .string()
    .default('')
    .transform((list) => list.split(',').filter(Boolean))
    .pipe(z.array(z.enum(STORY_FILTERS))),
  exposure: z.enum(EXPOSURE_LEVELS).optional(),
  sort: z.enum(FEED_SORTS).default('newest'),
  severity: z.enum(SEVERITIES).optional(),
  fix: z.enum(FIX_STATES).optional(),
  source: z.enum(sources).optional(),
  // Postgres text cannot hold a NUL byte.
  search: z
    .string()
    .trim()
    .min(1)
    .max(100)
    .refine((text) => !text.includes('\0'), 'search must not contain NUL')
    .optional(),
});
const cveParams = z.strictObject({
  cveId: z
    .string()
    .regex(/^CVE-\d{4}-\d{4,}$/i, 'cveId must look like CVE-2026-12345')
    .transform((cveId) => cveId.toUpperCase()),
});
const devicesQuery = z.strictObject({
  ...paginationShape,
  exposure: z.enum(['exposed', 'fixed', 'unknown', 'possible']).default('exposed'),
});

export default (): Router => {
  const router = Router();

  router.get('/', async (req, res) => {
    const query = parseInput(feedQuery, req.query, 'INVALID_QUERY');
    res.json(await getFeed(query));
  });

  router.get('/summary', async (req, res) => {
    parseInput(z.strictObject({}), req.query, 'INVALID_QUERY');
    res.json(await getWeekSummary());
  });

  router.get('/:cveId', async (req, res) => {
    const { cveId } = parseInput(cveParams, req.params, 'INVALID_PARAM');
    parseInput(z.strictObject({}), req.query, 'INVALID_QUERY');
    res.json(await getStoryDetail(cveId));
  });

  router.get('/:cveId/devices', async (req, res) => {
    const { cveId } = parseInput(cveParams, req.params, 'INVALID_PARAM');
    const { exposure, ...page } = parseInput(devicesQuery, req.query, 'INVALID_QUERY');
    res.json(await getStoryDevices(cveId, exposure, page));
  });

  return router;
};
