import { z } from 'zod';
import { askStructured, createChat, type ReasoningEffort } from './llm.js';
import { decodeEntities } from '../libs/entities.js';
import { createLogger } from '../libs/logger.js';
import type { StoryFacts } from './facts.js';

const log = createLogger('[STORY-WRITER]');
const MAX_HEADLINE = 120;
const MAX_SUMMARY = 500;
export const HEADLINE_TARGET = 90;

export type WriterFacts = Pick<
  StoryFacts,
  | 'cveId'
  | 'description'
  | 'kevName'
  | 'vendor'
  | 'product'
  | 'kevAdded'
  | 'exploitation'
  | 'fixedVersions'
>;
export type StoryText = { headline: string; summary: string; writtenBy: 'ai' | 'rule' };
export type StoryWriter = (facts: WriterFacts) => Promise<StoryText>;

const INSTRUCTIONS = `You write a vulnerability news feed for IT administrators.
Use only the facts in the input. Do not add products, versions, dates, attackers or impact that the input does not state.
The versions in fixedVersions contain the fix: write "before" them, never "up to" or "through" them.
Return:
- headline: at most ${HEADLINE_TARGET} characters. Name the affected product, the part of it the input names (for example ANGLE, Passwords or the JavaScript engine), the kind of flaw in plain words (for example memory bug, missing permission check, SQL injection, path traversal) and what an attacker can do. Several flaws in one product come out together, so the headline must tell this flaw apart from the others: "Chrome flaw lets attackers run code" says too little.
- summary: one or two short plain-English sentences: what is affected, what an attacker can do, and whether it is exploited. When the input does not say it is exploited, write "not confirmed as exploited": other reports may exist. No CVSS numbers, no jargon such as "use after free" without explaining it.`;

const storyTextSchema = z.object({ headline: z.string(), summary: z.string() });

// Every Linux kernel CVE text opens with this sentence; the commit subject after it is the news.
const KERNEL_PREAMBLE = /^In the Linux kernel, the following vulnerability has been resolved:\s*/;

const firstSentence = (text: string): string =>
  text.replace(KERNEL_PREAMBLE, '').split(/(?<=\.)\s|\n/)[0] ?? text;

// Cut at the last word boundary, not mid-word.
const clip = (text: string, max: number): string =>
  text.length > max
    ? `${text
        .slice(0, max - 1)
        .replace(/\s+\S*$/, '')
        .trimEnd()}…`
    : text;

export const ruleText = (facts: WriterFacts): StoryText => ({
  headline: clip(decodeEntities(facts.kevName ?? firstSentence(facts.description)), MAX_HEADLINE),
  summary: clip(decodeEntities(facts.description.replace(KERNEL_PREAMBLE, '')), MAX_SUMMARY),
  writtenBy: 'rule',
});

export const isReportedExploited = (facts: WriterFacts): boolean =>
  facts.kevAdded !== null || facts.exploitation === 'active';

export const promptInput = (facts: WriterFacts) => ({
  cve: facts.cveId,
  vendor: facts.vendor,
  product: facts.product,
  nvdDescription: facts.description,
  cisaName: facts.kevName,
  exploitedInTheWild: isReportedExploited(facts),
  fixedVersions: facts.fixedVersions,
});

export type { ReasoningEffort };
type WriterOptions = { apiKey?: string; model: string; baseURL?: string; effort?: ReasoningEffort };

export const createStoryWriter = ({
  apiKey,
  model,
  baseURL,
  effort = 'none',
}: WriterOptions): StoryWriter => {
  if (!apiKey) {
    return async (facts) => ruleText(facts);
  }
  const chat = createChat({ apiKey, model, baseURL, effort, maxTokens: 1_000 });
  return async (facts) => {
    try {
      const parsed = await askStructured(
        chat,
        storyTextSchema,
        'story_text',
        INSTRUCTIONS,
        promptInput(facts),
      );
      return {
        headline: clip(parsed.headline, MAX_HEADLINE),
        summary: clip(parsed.summary, MAX_SUMMARY),
        writtenBy: 'ai',
      };
    } catch (error) {
      log.warn('ai.failed', { cveId: facts.cveId, error });
      return ruleText(facts);
    }
  };
};
