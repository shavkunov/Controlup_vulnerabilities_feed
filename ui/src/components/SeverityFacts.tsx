import { Box, Link, Stack, Typography } from '@mui/material';
import type { StoryCard } from '../api/types';
import { percent } from '../format';

type Fact = { label: string; value: string; source: string; href: string };

const exploitedFact = (story: StoryCard): Fact => {
  const { severity, links } = story;
  if (severity.kevAdded && links.kev) {
    return {
      label: 'Exploited in the wild',
      value: `Yes, CISA KEV since ${severity.kevAdded}`,
      source: 'CISA KEV',
      href: links.kev,
    };
  }
  if (severity.exploitation === 'active') {
    return {
      label: 'Exploited in the wild',
      value: 'Yes, per CISA',
      source: 'NVD (CISA SSVC)',
      href: links.nvd,
    };
  }
  return {
    label: 'Exploited in the wild',
    value: 'Not confirmed by CISA or NVD',
    source: 'NVD',
    href: links.nvd,
  };
};

const SHOWN_FIXED_VERSIONS = 6;

const fixedVersionsText = (versions: string[]): string => {
  const hidden = versions.length - SHOWN_FIXED_VERSIONS;
  const shown = versions.slice(0, SHOWN_FIXED_VERSIONS).join(', ');
  return hidden > 0 ? `${shown} +${hidden} more` : shown;
};

// Without a fixed version read from NVD's record the page does not claim there is none: it points
// to the vendor advisory when there is one, and says "No fix listed yet" only when there is not.
const fixFact = (story: StoryCard): Fact => {
  const { severity, links } = story;
  if (severity.fixedVersions.length > 0) {
    return {
      label: 'Fixed version',
      value: fixedVersionsText(severity.fixedVersions),
      source: 'NVD',
      href: links.nvd,
    };
  }
  if (links.patch) {
    return { label: 'Fixed version', value: 'Patch available', source: 'Patch', href: links.patch };
  }
  if (links.advisory) {
    return {
      label: 'Fixed version',
      value: 'Check the vendor advisory',
      source: 'Vendor advisory',
      href: links.advisory,
    };
  }
  return { label: 'Fixed version', value: 'No fix listed yet', source: 'NVD', href: links.nvd };
};

const exploitSource = (url: string): string => {
  if (url.includes('nuclei-templates')) {
    return 'Nuclei template';
  }
  return url.includes('metasploit') ? 'Metasploit module' : 'Exploit reference';
};

const exploitFact = (story: StoryCard): Fact => {
  const { links } = story;
  if (links.exploit) {
    return {
      label: 'Public exploit',
      value: 'Yes',
      source: exploitSource(links.exploit),
      href: links.exploit,
    };
  }
  return {
    label: 'Public exploit',
    value: 'Proof of concept, per CISA',
    source: 'NVD (CISA SSVC)',
    href: links.nvd,
  };
};

const factsFor = (story: StoryCard): Fact[] => {
  const { severity, links } = story;
  const facts: Fact[] = [
    {
      label: `Severity, 0–10 (CVSS${severity.cvssVersion ? ` ${severity.cvssVersion}` : ''})`,
      value: severity.cvssScore === null ? 'Not rated yet' : severity.cvssScore.toFixed(1),
      source: 'NVD',
      href: links.nvd,
    },
  ];
  if (severity.epssScore !== null && severity.epssPercentile !== null && links.epss) {
    facts.push({
      label: 'Chance of attacks in 30 days (EPSS)',
      value: `${percent(severity.epssScore)} · top ${percent(1 - severity.epssPercentile)}`,
      source: 'FIRST EPSS',
      href: links.epss,
    });
  }
  facts.push(exploitedFact(story));
  if (story.badges.hasPublicExploit) {
    facts.push(exploitFact(story));
  }
  facts.push(fixFact(story));
  return facts;
};

export const SeverityFacts = ({ story }: { story: StoryCard }) => (
  <Stack direction="row" flexWrap="wrap" useFlexGap gap={1} component="dl" sx={{ m: 0 }}>
    {factsFor(story).map((fact) => (
      <Box
        key={fact.label}
        sx={{
          minWidth: 120,
          px: 1.5,
          py: 0.75,
          borderRadius: 1,
          bgcolor: '#F1F5FC',
          overflowWrap: 'anywhere',
        }}
      >
        <Typography component="dt" variant="caption" color="text.secondary">
          {fact.label}
        </Typography>
        <Typography component="dd" variant="body2" sx={{ m: 0, fontWeight: 600 }}>
          {fact.value}{' '}
          <Link
            href={fact.href}
            target="_blank"
            rel="noreferrer"
            variant="caption"
            sx={{ fontWeight: 400 }}
          >
            {fact.source}
          </Link>
        </Typography>
      </Box>
    ))}
  </Stack>
);
