import { z } from 'zod';
import { createLogger } from '../libs/logger.js';
import { normalizeUrl } from '../libs/url.js';
import { fetchJson } from './http.js';
import { type NvdCve, fetchNucleiTemplates } from './primary.js';
import { isHttpUrl } from './signals.js';

const log = createLogger('[ARTIFACTS]');

export type Artifact = { kind: 'poc' | 'metasploit' | 'nuclei'; url: string; title: string };
export type ArtifactIndex = { byCve: Map<string, Artifact[]>; isComplete: boolean };

const METASPLOIT_INDEX =
  'https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json';
const METASPLOIT_BLOB = 'https://github.com/rapid7/metasploit-framework/blob/master';

const metasploitSchema = z.record(
  z.string(),
  z.object({ name: z.string(), path: z.string(), references: z.array(z.string()).default([]) }),
);

type Pair = [cveId: string, artifact: Artifact];

export const parseMetasploit = (modules: z.infer<typeof metasploitSchema>): Pair[] =>
  Object.values(modules).flatMap((module) =>
    module.references
      .filter((reference) => /^CVE-\d{4}-\d{4,}$/.test(reference))
      .map((cveId): Pair => [
        cveId,
        { kind: 'metasploit', url: `${METASPLOIT_BLOB}${module.path}`, title: module.name },
      ]),
  );

const loadMetasploit = async (): Promise<Pair[]> => {
  const modules = await fetchJson(METASPLOIT_INDEX, metasploitSchema);
  return parseMetasploit(modules);
};

const loadNuclei = async (): Promise<Pair[]> => {
  const templates = await fetchNucleiTemplates();
  return [...templates].map(([cveId, url]) => [
    cveId,
    { kind: 'nuclei', url, title: `Nuclei template for ${cveId}` },
  ]);
};

export const loadArtifactIndex = async (): Promise<ArtifactIndex> => {
  const feeds = await Promise.allSettled([loadNuclei(), loadMetasploit()]);
  const byCve = new Map<string, Artifact[]>();
  let isComplete = true;
  for (const feed of feeds) {
    // An empty index is a broken one: as a baseline it would make every known exploit look new later.
    if (feed.status === 'rejected' || feed.value.length === 0) {
      isComplete = false;
      log.warn('artifacts.feed_unavailable', {
        error: feed.status === 'rejected' ? feed.reason : 'empty index',
      });
      continue;
    }
    for (const [cveId, artifact] of feed.value) {
      byCve.set(cveId, [...(byCve.get(cveId) ?? []), artifact]);
    }
  }
  return { byCve, isComplete };
};

// References NVD tags as exploit, one entry per page.
export const referenceArtifacts = (cve: NvdCve): Artifact[] =>
  (cve.references ?? [])
    .filter((reference) => reference.tags?.includes('Exploit') && isHttpUrl(reference.url))
    .map((reference) => {
      const url = normalizeUrl(reference.url);
      return { kind: 'poc', url, title: url.replace(/^https?:\/\//, '') };
    });

export const uniqueArtifacts = (artifacts: Artifact[]): Artifact[] => {
  const byUrl = new Map<string, Artifact>();
  for (const artifact of artifacts) {
    byUrl.set(artifact.url, byUrl.get(artifact.url) ?? artifact);
  }
  return [...byUrl.values()];
};
