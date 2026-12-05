import { z } from 'zod';

const ALL_SOURCES = ['cisa-kev', 'thehackernews', 'securityweek', 'hackernews', 'bluesky'] as const;

const envSchema = z.object({
  DATABASE_URL: z.string().min(1),
  PORT: z.coerce.number().int().positive().default(8000),
  CORS_ORIGIN: z.string().default('http://localhost:5173'),
  NEWS_REFRESH_MINUTES: z.coerce.number().int().min(0).max(1440).default(30),
  // Where news is collected from; facts are verified at KEV, NVD and EPSS whatever is listed here.
  NEWS_SOURCES: z
    .string()
    .default(ALL_SOURCES.join(','))
    .transform((list) => list.split(',').map((name) => name.trim()))
    .pipe(z.array(z.enum(ALL_SOURCES))),
  NVD_API_KEY: z.string().optional(),
  OPENAI_API_KEY: z.string().optional(),
  OPENAI_MODEL: z.string().default('gpt-6-luna'),
});

export const env = envSchema.parse(process.env);
