import {
  Box,
  Button,
  ButtonBase,
  Collapse,
  Grid,
  Link,
  Paper,
  Stack,
  Typography,
} from '@mui/material';
import { useState } from 'react';
import { Link as RouterLink } from 'react-router-dom';
import type { StoryCard } from '../api/types';
import { formatDate, plural, reportedBy, timeAgo } from '../format';
import { ExposureBox } from './ExposureBox';
import { FixGroupList, groupOf } from './FixGroup';
import { ChevronIcon } from './Icons';
import { SeverityFacts } from './SeverityFacts';
import { SourceLogo } from './SourceLogo';
import { StoryBadges } from './StoryBadges';
import { EXPOSURE_TINTS, ExposurePill, SeverityTile, severityOf } from './StorySignals';

// The description is NVD's (or written from it), so the CVE id links there.
export const CveLink = ({ story }: { story: StoryCard }) => (
  <Link href={story.links.nvd} target="_blank" rel="noreferrer" sx={{ fontFamily: 'monospace' }}>
    {story.cveId}
  </Link>
);

// On a closed card the source and badges already say these; a later change is always named.
const FIRST_NEWS = new Set(['published', 'reported', 'kev_added']);

type BylineProps = { story: StoryCard; isCompact?: boolean };

export const StoryByline = ({ story, isCompact = false }: BylineProps) => (
  <Stack direction="row" alignItems="center" spacing={1} flexWrap="wrap" useFlexGap>
    {story.leadSource && (
      <SourceLogo source={story.leadSource.source} label={story.leadSource.label} />
    )}
    <Typography variant="body2" color="text.secondary">
      {story.leadSource && (
        <>
          <Link
            href={story.leadSource.url}
            target="_blank"
            rel="noreferrer"
            sx={{ fontWeight: 600, position: 'relative', zIndex: 1 }}
          >
            {story.leadSource.label}
          </Link>
          {!isCompact && story.sourceCount > 1 && ` +${plural(story.sourceCount - 1, 'source')}`}
          {' · '}
        </>
      )}
      <Box
        component="time"
        dateTime={story.bumpedAt}
        title={[story.latestEvent?.detail, formatDate(story.bumpedAt)].filter(Boolean).join(' · ')}
        sx={{ fontWeight: 600, color: 'text.primary' }}
      >
        {timeAgo(story.bumpedAt)}
      </Box>
      {story.latestEvent &&
        !(isCompact && FIRST_NEWS.has(story.latestEvent.kind)) &&
        ` · ${story.latestEvent.detail}`}
    </Typography>
  </Stack>
);

const StoryDetails = ({ story }: { story: StoryCard }) => (
  <Grid container spacing={2} sx={{ pt: 2 }}>
    <Grid item xs={12} md={7}>
      {groupOf(story) ? (
        <FixGroupList members={story.sameFix ?? []} />
      ) : (
        <StoryFacts story={story} />
      )}
    </Grid>
    <Grid item xs={12} md={5}>
      <ExposureBox cveId={story.cveId} exposure={story.exposure} />
    </Grid>
  </Grid>
);

const StoryFacts = ({ story }: { story: StoryCard }) => (
  <Stack spacing={1.25} alignItems="flex-start">
    <Typography variant="body2" color="text.secondary">
      <CveLink story={story} />
      {' — '}
      {story.summary}
    </Typography>
    <SeverityFacts story={story} />
    <Typography variant="caption" color="text.secondary">
      {story.latestEvent?.detail && `Latest: ${story.latestEvent.detail} · `}
      Reported by {reportedBy(story)} · following since {formatDate(story.firstSeenAt)}
    </Typography>
    <Button component={RouterLink} to={`/news/${story.cveId}`} variant="outlined" size="small">
      Open full story
    </Button>
  </Stack>
);

// The closed card answers three questions: what happened, how severe it is, does it concern me.
export const StoryItem = ({ story }: { story: StoryCard }) => {
  const [isOpen, setIsOpen] = useState(false);
  const group = groupOf(story);
  return (
    <Box component="li" sx={{ listStyle: 'none', mb: 1 }}>
      <Paper
        component="article"
        sx={{
          p: 1.5,
          borderLeft: 4,
          borderLeftColor: severityOf(story.severity.cvssScore).bg,
          bgcolor: EXPOSURE_TINTS[story.exposure.level],
          boxShadow: '0 6px 22px #081E3D12',
        }}
      >
        <Box
          sx={{
            position: 'relative',
            display: 'grid',
            alignItems: 'center',
            columnGap: 2,
            rowGap: 1,
            gridTemplateColumns: { xs: '64px 1fr auto', md: '64px 1fr auto auto' },
          }}
        >
          <SeverityTile story={story} />
          <Stack spacing={0.5} sx={{ minWidth: 0 }}>
            <StoryByline story={story} isCompact />
            {story.productName && (
              <Typography
                variant="body2"
                title="Affected product, from NVD"
                sx={{
                  fontWeight: 700,
                  fontSize: '0.75rem',
                  textTransform: 'uppercase',
                  letterSpacing: '0.04em',
                  color: 'text.secondary',
                  overflowWrap: 'anywhere',
                }}
              >
                {story.productName}
              </Typography>
            )}
            <Typography variant="h2" component="h2" sx={{ fontSize: '1rem' }}>
              {/* The ::after makes the whole row the click target; the links sit above it. */}
              <ButtonBase
                aria-expanded={isOpen}
                onClick={() => setIsOpen(!isOpen)}
                disableRipple
                sx={{
                  font: 'inherit',
                  textAlign: 'left',
                  position: 'static',
                  '&::after': { content: '""', position: 'absolute', inset: 0, borderRadius: 1 },
                  '&:hover': { textDecoration: 'underline' },
                  '&.Mui-focusVisible::after': { outline: '2px solid #1976D2' },
                }}
              >
                {group ? group.headline : story.headline}
              </ButtonBase>
            </Typography>
            {group && (
              <Typography
                variant="body2"
                color="text.secondary"
                title="Same product and first fixed version, both from NVD"
              >
                {group.groupedBy}
              </Typography>
            )}
            <StoryBadges badges={story.badges} />
          </Stack>
          <Box sx={{ gridColumn: { xs: '2 / 4', md: 'auto' }, gridRow: { xs: 2, md: 'auto' } }}>
            <ExposurePill cveId={story.cveId} exposure={story.exposure} />
          </Box>
          <ChevronIcon
            sx={{ color: 'text.secondary', transform: isOpen ? 'rotate(180deg)' : 'none' }}
          />
        </Box>
        <Collapse in={isOpen} unmountOnExit>
          <StoryDetails story={story} />
        </Collapse>
      </Paper>
    </Box>
  );
};
