import {
  HEADLINE_TARGET,
  type StoryText,
  type WriterFacts,
  isReportedExploited,
  promptInput,
} from './writer.js';

// "One or two short plain-English sentences": two sentences of about 25 words.
const SUMMARY_SENTENCES = 2;
const SUMMARY_TARGET = 300;
const NEGATION_WINDOW_WORDS = 3;

// The writer's instructions as checks. A "fact" hit is a wrong fact, so the refresh job shows the
// source wording instead; a "read" hit means a person should read the text; "style" misses format.
export const CHECKS = {
  'unknown-number': {
    kind: 'fact',
    label: 'Version, CVE id, year or month the input does not contain',
  },
  'wrong-exploitation': { kind: 'fact', label: 'Exploitation statement contradicts the input' },
  'fixed-as-affected': { kind: 'fact', label: 'Calls a fixed version affected ("up to 1.2")' },
  'unknown-name': { kind: 'read', label: 'Summary names something the input does not contain' },
  jargon: { kind: 'read', label: 'Jargon term (fine only if explained)' },
  'exploitation-unstated': { kind: 'fact', label: 'Exploited, but the text does not say so' },
  'product-missing': { kind: 'style', label: 'Headline does not name the vendor or product' },
  'component-missing': {
    kind: 'style',
    label: 'Headline does not name the component the input names',
  },
  'headline-too-long': { kind: 'style', label: `Headline over ${HEADLINE_TARGET} characters` },
  'summary-too-long': {
    kind: 'style',
    label: `Summary over ${SUMMARY_SENTENCES} sentences or ${SUMMARY_TARGET} characters`,
  },
  cvss: { kind: 'style', label: 'Mentions CVSS or a score' },
} as const;

export type CheckName = keyof typeof CHECKS;
export type Problem = { check: CheckName; detail: string };

// "May" is left out: it is also a verb.
const NUMBER_OR_DATE =
  /CVE-\d{4}-\d{4,}|\d+(?:\.\d+)+|\b(?:19|20)\d{2}\b|\b(?:January|February|March|April|June|July|August|September|October|November|December)\b/gi;
const CLAIMS_EXPLOITED =
  /\b(?:actively exploited|exploited in the wild|in the wild|(?:is|are|was|were|being|been) (?:actively )?exploited|known exploited|under (?:active )?attack|used in (?:\w+ )?attacks|(?:attackers|hackers|threat actors|criminals) (?:are|were|have been) (?:already |actively )?(?:using|exploiting|abusing)|zero-day)\b/i;
const DENIES_EXPLOITED = [
  /\bno (?:known |public |reported |active )?(?:exploitation|exploits?|attacks)\b/i,
  /\bnot (?:(?:known|reported|confirmed) (?:to be |as )|yet |currently )?(?:being )?exploited\b/i,
  /\bno (?:reports?|evidence|signs?|indication)\b[^.]*\b(?:exploit\w*|attacks?|in the wild)\b/i,
];
const NEGATION = /^(?:no|not|never|without)$/i;
// "hasn't", "isn’t": read as "has not", or the claim "been exploited" loses its negation.
const CONTRACTED_NOT = /n['’]t\b/gi;
const JARGON =
  /\b(?:use[- ]after[- ]free|out[- ]of[- ]bounds|(?:heap|stack|buffer|integer) (?:overflow|underflow)|type confusion|null pointer|race condition|double free|deserializ\w+|memory corruption|TOCTOU|SSRF|XSS|CSRF)\b/gi;
// "up to 1.2, 1.3 and 1.4", "through 1.2", "1.2 and earlier": the named versions are affected too.
const INCLUSIVE_VERSIONS =
  /\b(?:up to(?: and including)?|through)(?: versions?)?((?:(?:,| and| or)*\s+v?\d+(?:\.\d+)*)+)|(\d+(?:\.\d+)+) (?:and|or) (?:earlier|below|prior)\b/gi;
const VERSION = /\d+(?:\.\d+)+\S*/g;
const CVSS = /\bCVSS\w*|\bscore\b/i;
const GENERIC_WORDS = new Set([
  'and',
  'the',
  'for',
  'multiple',
  'product',
  'products',
  'inc',
  'corp',
  'corporation',
  'software',
  'foundation',
  'project',
  'systems',
  'technologies',
]);

const sentences = (text: string): string[] =>
  text.split(/(?<=[.!?])\s+|\n+/).filter((sentence) => sentence.trim() !== '');

const words = (text: string): string[] =>
  text.match(/[\p{L}\p{N}][\p{L}\p{N}+._-]*[\p{L}\p{N}+]|[\p{L}\p{N}]/gu) ?? [];

const unique = (items: string[]): string[] => [...new Set(items)];

type Statement = 'exploited' | 'not exploited';

// "has not been exploited" is a denial; "no fix yet, and attackers are exploiting it" is not:
// a negation counts only in the few words right before the claim.
const sentenceStatement = (text: string): Statement | null => {
  const sentence = text.replace(CONTRACTED_NOT, ' not');
  if (DENIES_EXPLOITED.some((denial) => denial.test(sentence))) {
    return 'not exploited';
  }
  const claim = CLAIMS_EXPLOITED.exec(sentence);
  if (!claim) {
    return null;
  }
  // The negation must be in the claim's own clause ("Attackers don't need credentials; exploited…").
  // Commas and dashes are not clause ends: "has not, so far, been exploited" is a denial.
  const clause = sentence.slice(0, claim.index).split(/[;:]/).pop() ?? '';
  const before = words(clause).slice(-NEGATION_WINDOW_WORDS);
  return before.some((word) => NEGATION.test(word)) ? 'not exploited' : 'exploited';
};

export const exploitationStatement = (text: string): Statement | null => {
  const statements = sentences(text).map(sentenceStatement);
  if (statements.includes('exploited')) {
    return 'exploited';
  }
  return statements.includes('not exploited') ? 'not exploited' : null;
};

// Chrome and Chromium, Window and Windows: words match on their first five letters.
const stem = (word: string): string => word.toLowerCase().slice(0, 5);

const namesProduct = (facts: WriterFacts, headline: string): boolean => {
  const productWords = words(`${facts.vendor ?? ''} ${facts.product ?? ''}`.replace(/_/g, ' '))
    .map((word) => word.toLowerCase())
    .filter((word) => word.length >= 3 && !GENERIC_WORDS.has(word));
  const headlineStems = new Set(words(headline).map(stem));
  return productWords.length === 0 || productWords.some((word) => headlineStems.has(stem(word)));
};

// "Use after free in ANGLE in Google Chrome …" (Chromium), "… in the JavaScript Engine component" (Mozilla).
const COMPONENT = /^[\w\s-]{3,60}? in ([^.]{2,40}?) in \w|\bin the ([^.]{2,40}?) component\b/;

const namesComponent = (facts: WriterFacts, headline: string): boolean => {
  const match = COMPONENT.exec(facts.description);
  const component = (match?.[1] ?? match?.[2] ?? '').replace(/^the /i, '');
  const headlineStems = new Set(words(headline).map(stem));
  return component === '' || words(component).some((word) => headlineStems.has(stem(word)));
};

export const findProblems = (
  facts: WriterFacts,
  text: Pick<StoryText, 'headline' | 'summary'>,
): Problem[] => {
  const input = JSON.stringify(promptInput(facts)).toLowerCase();
  const isInInput = (token: string): boolean => input.includes(token.toLowerCase());
  const both = `${text.headline}\n${text.summary}`;
  const problems: Problem[] = [];
  const add = (check: CheckName, details: string[]): void => {
    if (details.length > 0) {
      problems.push({ check, detail: unique(details).join(', ') });
    }
  };

  add(
    'unknown-number',
    [...both.matchAll(NUMBER_OR_DATE)].map(([token]) => token).filter((token) => !isInInput(token)),
  );

  const fixed = new Set(facts.fixedVersions.flatMap((version) => version.match(VERSION) ?? []));
  add(
    'fixed-as-affected',
    [...both.matchAll(INCLUSIVE_VERSIONS)]
      .flatMap(([, listed, single]) => (listed ?? single ?? '').match(/\d+(?:\.\d+)+/g) ?? [])
      .filter((version) => fixed.has(version)),
  );

  const isExploited = isReportedExploited(facts);
  const statement = exploitationStatement(both);
  // Fail safe: when the reading is unsure, the page falls back to the source wording. On an
  // exploited story a negation anywhere in a sentence about exploitation is a doubt; on another
  // story any claim of exploitation that is not a plain denial is one.
  const isDoubtful = sentences(both.replace(CONTRACTED_NOT, ' not')).some((sentence) => {
    const isAboutExploitation = /exploit/i.test(sentence) || CLAIMS_EXPLOITED.test(sentence);
    return isExploited
      ? isAboutExploitation && words(sentence).some((word) => NEGATION.test(word))
      : isAboutExploitation && !DENIES_EXPLOITED.some((denial) => denial.test(sentence));
  });
  if ((statement && (statement === 'exploited') !== isExploited) || isDoubtful) {
    add('wrong-exploitation', [
      `text: ${statement}, input: ${isExploited ? 'exploited' : 'not exploited'}`,
    ]);
  }
  if (!statement && isExploited) {
    add('exploitation-unstated', ['input: exploited']);
  }

  const summaryNames = sentences(text.summary).flatMap((sentence) =>
    words(sentence)
      .slice(1)
      .filter((word) => /\p{Lu}/u.test(word) && !isInInput(word)),
  );
  add('unknown-name', summaryNames);
  add(
    'jargon',
    [...both.matchAll(JARGON)].map(([term]) => term.toLowerCase()),
  );

  if (!namesProduct(facts, text.headline)) {
    add('product-missing', [`${facts.vendor ?? '-'} / ${facts.product ?? '-'}`]);
  }
  if (!namesComponent(facts, text.headline)) {
    add('component-missing', [COMPONENT.exec(facts.description)?.slice(1).find(Boolean) ?? '']);
  }
  if (text.headline.length > HEADLINE_TARGET) {
    add('headline-too-long', [`${text.headline.length} characters`]);
  }
  const sentenceCount = sentences(text.summary).length;
  if (sentenceCount > SUMMARY_SENTENCES || text.summary.length > SUMMARY_TARGET) {
    add('summary-too-long', [`${sentenceCount} sentences, ${text.summary.length} characters`]);
  }
  add('cvss', CVSS.exec(both) ?? []);
  return problems;
};

export const factProblems = (
  facts: WriterFacts,
  text: Pick<StoryText, 'headline' | 'summary'>,
): Problem[] =>
  findProblems(facts, text).filter((problem) => CHECKS[problem.check].kind === 'fact');
