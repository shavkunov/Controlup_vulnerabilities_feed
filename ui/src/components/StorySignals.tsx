import { Chip, Link, Typography } from '@mui/material';
import { Link as RouterLink } from 'react-router-dom';
import type { Exposure, ExposureLevel, ExposureState, StoryCard } from '../api/types';
import { plural } from '../format';
import { explainExposure } from './ExposureBox';
import { DevicesIcon } from './Icons';

type Severity = { label: string; color: string; bg: string };

// CVSS rating bands, the same as the API's severity filter.
export const severityOf = (score: number | null): Severity => {
  if (score === null) {
    return { label: 'Not rated', color: '#0C182E', bg: '#CBD3DF' };
  }
  if (score >= 9) {
    return { label: 'Critical', color: '#fff', bg: '#B3121D' };
  }
  if (score >= 7) {
    return { label: 'High', color: '#fff', bg: '#C2410C' };
  }
  if (score >= 4) {
    return { label: 'Medium', color: '#4A3500', bg: '#FFD666' };
  }
  return { label: 'Low', color: '#0C182E', bg: '#CBD3DF' };
};

export const SeverityTile = ({ story }: { story: StoryCard }) => {
  const { cvssScore } = story.severity;
  const { label, color, bg } = severityOf(cvssScore);
  return (
    <Link
      href={story.links.nvd}
      target="_blank"
      rel="noreferrer"
      underline="none"
      title="CVSS severity, 0–10. Source: NVD"
      sx={{
        position: 'relative',
        zIndex: 1,
        py: 0.75,
        borderRadius: 1,
        textAlign: 'center',
        color,
        bgcolor: bg,
      }}
    >
      <Typography
        component="span"
        sx={{ display: 'block', fontSize: '1.25rem', fontWeight: 700, lineHeight: 1.1 }}
      >
        {cvssScore === null ? '–' : cvssScore.toFixed(1)}
      </Typography>
      <Typography component="span" sx={{ display: 'block', fontSize: '0.7rem', fontWeight: 600 }}>
        {label}
      </Typography>
    </Link>
  );
};

export const EXPOSURE_TINTS: Record<ExposureLevel, string | undefined> = {
  affected: '#FFF1F1',
  possible: '#FFF9E8',
  'not-found': undefined,
  'not-checked': undefined,
};

type Pill = { text: string; state: ExposureState; color: string; bg: string };

const pillFor = (exposure: Exposure): Pill => {
  const { level, exposedDevices, possibleDevices, unknownDevices } = exposure;
  // Name the application: that is the system to look at.
  const on = (app: string | null | undefined, count: number) =>
    app ? `${app} on ${plural(count, 'device')}` : plural(count, 'device');
  const quiet = { state: 'unknown', color: 'text.secondary', bg: 'transparent' } as const;
  if (level === 'affected') {
    const text = `Affects you: ${on(exposure.topApplication, exposedDevices)}`;
    return { text, state: 'exposed', color: '#fff', bg: '#B3121D' };
  }
  if (level === 'possible') {
    const text = `May affect you: ${on(exposure.possibleApplications[0], possibleDevices)}`;
    return { text, state: 'possible', color: '#4A3500', bg: '#FFD666' };
  }
  if (level === 'not-found') {
    return { text: `None found, ${unknownDevices} unknown`, ...quiet };
  }
  return { text: 'Not scanned yet', ...quiet };
};

export const ExposurePill = ({ cveId, exposure }: { cveId: string; exposure: Exposure }) => {
  const { text, state, color, bg } = pillFor(exposure);
  return (
    <Chip
      component={RouterLink}
      to={`/news/${cveId}?exposure=${state}#devices`}
      clickable
      size="small"
      variant={bg === 'transparent' ? 'outlined' : 'filled'}
      label={text}
      title={explainExposure(exposure)}
      icon={<DevicesIcon sx={{ '&&': { color } }} />}
      sx={{ position: 'relative', zIndex: 1, color, bgcolor: bg, '&&:hover': { bgcolor: bg } }}
    />
  );
};
