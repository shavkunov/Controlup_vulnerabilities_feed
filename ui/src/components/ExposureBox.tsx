import { Box, Link, Paper, Stack, Typography } from '@mui/material';
import { Link as RouterLink } from 'react-router-dom';
import type { Exposure, ExposureState } from '../api/types';
import { plural } from '../format';
import { BRAND } from '../theme';

type Metric = { label: string; value: number; state?: ExposureState; color: string };

const metricsFor = (exposure: Exposure): Metric[] => [
  exposure.isInCatalog
    ? {
        label: 'Exposed devices',
        value: exposure.exposedDevices,
        state: 'exposed',
        color: exposure.exposedDevices > 0 ? 'error.main' : 'text.primary',
      }
    : {
        label: 'Possibly exposed',
        value: exposure.possibleDevices,
        state: 'possible',
        color: exposure.possibleDevices > 0 ? 'warning.dark' : 'text.primary',
      },
  {
    label: 'Applications',
    value: exposure.isInCatalog
      ? exposure.exposedApplications
      : exposure.possibleApplications.length,
    color: 'text.primary',
  },
  {
    label: 'Unknown',
    value: exposure.unknownDevices,
    state: 'unknown',
    color: exposure.unknownDevices > 0 ? 'warning.dark' : 'text.primary',
  },
  {
    label: 'Remediated',
    value: exposure.fixedDevices,
    state: 'fixed',
    color: exposure.fixedDevices > 0 ? 'success.dark' : 'text.primary',
  },
];

// The numbers in words, with the total they are part of.
export const explainExposure = (exposure: Exposure): string => {
  const { totalDevices, exposedDevices, fixedDevices, unknownDevices, possibleDevices } = exposure;
  if (!exposure.isInCatalog) {
    const match =
      possibleDevices > 0
        ? ` ${plural(possibleDevices, 'device')} run an application with a matching name.`
        : '';
    return `No scan has checked this flaw yet, so 0 does not mean safe.${match} ${unknownDevices} of ${plural(totalDevices, 'device')} were not scanned recently.`;
  }
  const noSign = totalDevices - exposedDevices - fixedDevices - unknownDevices;
  return `Of ${plural(totalDevices, 'device')}: ${exposedDevices} have the flaw, ${fixedDevices} are fixed according to the scanner, ${noSign} show no sign of it, ${unknownDevices} unknown (not scanned recently).`;
};

// How the whole fleet splits; the sentence below says the same in words.
const FleetBar = ({ exposure }: { exposure: Exposure }) => {
  const { totalDevices, exposedDevices, fixedDevices, unknownDevices } = exposure;
  const parts = [
    { key: 'exposed', value: exposedDevices, color: '#D3123F' },
    { key: 'fixed', value: fixedDevices, color: '#12A574' },
    { key: 'unknown', value: unknownDevices, color: BRAND.amber },
    {
      key: 'none',
      value: totalDevices - exposedDevices - fixedDevices - unknownDevices,
      color: '#D5DEEC',
    },
  ];
  return (
    <Box
      aria-hidden
      sx={{ display: 'flex', gap: '2px', height: 10, borderRadius: 5, overflow: 'hidden', mb: 1.5 }}
    >
      {parts
        .filter((part) => part.value > 0)
        .map((part) => (
          <Box key={part.key} sx={{ flexGrow: part.value, minWidth: 4, bgcolor: part.color }} />
        ))}
    </Box>
  );
};

export const ExposureBox = ({ cveId, exposure }: { cveId: string; exposure: Exposure }) => {
  const isHit = exposure.exposedDevices > 0;
  return (
    <Paper
      component="section"
      aria-label={`Your exposure to ${cveId}`}
      sx={{
        p: 2,
        background: isHit
          ? 'linear-gradient(160deg, #FFE9F0, #FFF6E3)'
          : 'linear-gradient(160deg, #EEF4FF, #F6F0FF)',
        borderColor: isHit ? 'primary.main' : 'transparent',
        height: '100%',
      }}
    >
      <Typography variant="h3" component="h3">
        Your exposure
      </Typography>
      <Stack direction="row" columnGap={2} rowGap={1} flexWrap="wrap" sx={{ my: 1 }}>
        {metricsFor(exposure).map((metric) => (
          <Box key={metric.label}>
            {metric.state ? (
              <Link
                component={RouterLink}
                to={`/news/${cveId}?exposure=${metric.state}#devices`}
                underline="hover"
                variant="h4"
                sx={{ color: metric.color }}
                aria-label={`${metric.value} ${metric.label.toLowerCase()}, show devices`}
              >
                {metric.value}
              </Link>
            ) : (
              <Typography variant="h4" component="p" sx={{ color: metric.color }}>
                {metric.value}
              </Typography>
            )}
            <Typography variant="caption" color="text.secondary" component="p">
              {metric.label}
            </Typography>
          </Box>
        ))}
      </Stack>
      {exposure.isInCatalog && <FleetBar exposure={exposure} />}
      <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>
        {explainExposure(exposure)}
      </Typography>
      <Typography
        variant="body2"
        sx={{
          fontWeight: 600,
          p: 1.25,
          borderRadius: 1,
          bgcolor: 'background.paper',
          borderLeft: `4px solid ${isHit ? BRAND.magenta : BRAND.violet}`,
        }}
      >
        <Box component="span" sx={{ color: isHit ? 'primary.main' : 'secondary.main' }}>
          First:{' '}
        </Box>
        {exposure.firstAction}
      </Typography>
    </Paper>
  );
};
