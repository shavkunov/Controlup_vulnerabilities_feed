import {
  Alert,
  Box,
  Button,
  Grid,
  Paper,
  Skeleton,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Typography,
} from '@mui/material';
import { Link as RouterLink, useParams, useSearchParams } from 'react-router-dom';
import { useStory } from '../api/stories';
import type { StoryDetail } from '../api/types';
import { DevicesTable, statesFor } from '../components/DevicesTable';
import { ExposureBox } from '../components/ExposureBox';
import { HeroPage } from '../components/Hero';
import { BackIcon } from '../components/Icons';
import { ScoreRing } from '../components/ScoreRing';
import { SeverityFacts } from '../components/SeverityFacts';
import { SourceList } from '../components/SourceList';
import { StoryBadges } from '../components/StoryBadges';
import { CheckedFacts } from '../components/CheckedFacts';
import { ArtifactList, StoryTimeline } from '../components/StoryTimeline';
import { CveLink, StoryByline } from '../components/StoryItem';
import { formatDate, plural, reportedBy } from '../format';

const Section = ({ title, children }: { title: string; children: React.ReactNode }) => (
  <Paper
    component="section"
    aria-label={title}
    sx={{ p: 2.5, boxShadow: '0 6px 22px #081E3D12', overflowX: 'auto' }}
  >
    <Typography variant="h3" component="h2" gutterBottom>
      {title}
    </Typography>
    {children}
  </Paper>
);

const Applications = ({ story }: { story: StoryDetail }) =>
  story.applications.length === 0 ? (
    <Typography variant="body2" color="text.secondary">
      No scan in your environment has reported this CVE.
      {story.exposure.possibleApplications.length > 0 &&
        ` ${plural(story.exposure.possibleDevices, 'device')} run ${story.exposure.possibleApplications.join(', ')}, which matches the affected product by name (versions not compared).`}
    </Typography>
  ) : (
    <Table size="small" aria-label="Applications and versions">
      <TableHead>
        <TableRow>
          {['Application / version', 'Exposed devices', 'Remediated (per scanner)'].map(
            (column) => (
              <TableCell
                key={column}
                sx={{
                  fontSize: '0.7rem',
                  fontWeight: 700,
                  textTransform: 'uppercase',
                  color: 'text.secondary',
                }}
              >
                {column}
              </TableCell>
            ),
          )}
        </TableRow>
      </TableHead>
      <TableBody>
        {story.applications.flatMap((application) => [
          <TableRow key={application.name} sx={{ bgcolor: 'grey.50' }}>
            <TableCell sx={{ fontWeight: 700 }}>{application.name}</TableCell>
            <TableCell
              sx={{
                fontWeight: 700,
                color: application.exposedDevices > 0 ? 'error.main' : undefined,
              }}
            >
              {application.exposedDevices}
            </TableCell>
            <TableCell sx={{ fontWeight: 700 }}>{application.fixedDevices}</TableCell>
          </TableRow>,
          ...application.versions.map((version) => (
            <TableRow key={`${application.name}-${version.version}`}>
              <TableCell sx={{ pl: 4, fontFamily: 'monospace' }}>
                {version.version ?? 'unknown version'}
              </TableCell>
              <TableCell>{version.exposedDevices}</TableCell>
              <TableCell>{version.fixedDevices}</TableCell>
            </TableRow>
          )),
        ])}
      </TableBody>
    </Table>
  );

const StoryBody = ({ story }: { story: StoryDetail }) => {
  const [searchParams, setSearchParams] = useSearchParams();
  const states = statesFor(story.exposure);
  const rawState = searchParams.get('exposure');
  const state = states.find((option) => option === rawState) ?? states[0] ?? 'unknown';
  const page = Math.max(1, Number.parseInt(searchParams.get('page') ?? '', 10) || 1);
  return (
    <Stack spacing={2}>
      <Paper component="article" sx={{ p: 3, boxShadow: '0 10px 28px #081E3D1F' }}>
        <Stack spacing={1.5}>
          <Stack direction="row" spacing={2} alignItems="center">
            <ScoreRing score={story.severity.cvssScore} />
            <StoryByline story={story} />
          </Stack>
          <Typography color="text.secondary">
            <CveLink story={story} />
            {story.productName && ` · ${story.productName}`}
            {' — '}
            {story.summary}
          </Typography>
          <Typography variant="caption" color="text.secondary">
            {story.writtenBy === 'ai'
              ? 'Headline and summary written by AI from the NVD and CISA text.'
              : 'Headline and summary taken from the CISA/NVD text.'}{' '}
            Following since {formatDate(story.firstSeenAt)} · reported by {reportedBy(story)}.
          </Typography>
          <StoryBadges badges={story.badges} isExplained />
          <SeverityFacts story={story} />
        </Stack>
      </Paper>
      <Box>
        <Grid container spacing={2} alignItems="flex-start">
          <Grid item xs={12} md={5}>
            <ExposureBox cveId={story.cveId} exposure={story.exposure} />
          </Grid>
          <Grid item xs={12} md={7}>
            <Section title="Applications and versions">
              {story.applications.length > 0 && (
                <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>
                  Each row is one installed version: how many devices on it have the flaw, and how
                  many the scanner counts as fixed. The scanner can count a device as fixed on a
                  version older than the fixed version above.
                </Typography>
              )}
              <Applications story={story} />
            </Section>
          </Grid>
        </Grid>
      </Box>
      <Box id="devices">
        <Section title="Devices">
          <DevicesTable
            cveId={story.cveId}
            exposure={story.exposure}
            state={state}
            page={page}
            staleAfterDays={story.scan.staleAfterDays}
            onChange={(next) =>
              setSearchParams({ exposure: next.state, page: String(next.page) }, { replace: true })
            }
          />
          {story.scan.asOf && (
            <Typography variant="caption" color="text.secondary">
              Scan data as of {formatDate(story.scan.asOf)}.
            </Typography>
          )}
        </Section>
      </Box>
      <Box>
        <Grid container spacing={2}>
          <Grid item xs={12} md={6}>
            <Stack spacing={2}>
              <Section title="What changed">
                <StoryTimeline events={story.events} />
              </Section>
              {story.artifacts.length > 0 && (
                <Section title={`Public exploits (${story.artifacts.length})`}>
                  <ArtifactList artifacts={story.artifacts} />
                </Section>
              )}
            </Stack>
          </Grid>
          <Grid item xs={12} md={6}>
            <Stack spacing={2}>
              {story.checkedFacts.length > 0 && (
                <Section title="Claims checked at the primary sources">
                  <CheckedFacts facts={story.checkedFacts} />
                </Section>
              )}
              <Section title={`Reported by ${reportedBy(story)}`}>
                <SourceList sources={story.sources} />
              </Section>
            </Stack>
          </Grid>
        </Grid>
      </Box>
    </Stack>
  );
};

export const StoryPage = () => {
  const { cveId = '' } = useParams();
  const { data, isPending, isError, error } = useStory(cveId);
  return (
    <HeroPage
      hero={
        <>
          <Button
            component={RouterLink}
            to="/news"
            startIcon={<BackIcon />}
            color="inherit"
            variant="outlined"
            size="small"
            sx={{ mb: 2 }}
          >
            Vulnerability News
          </Button>
          <Typography variant="h1" sx={{ fontSize: { xs: '1.6rem', md: '2.2rem' }, maxWidth: 960 }}>
            {data?.headline ?? cveId}
          </Typography>
        </>
      }
    >
      {isPending && <Skeleton variant="rounded" height={320} aria-label="Loading story" />}
      {isError && (
        <Alert severity="error">
          {(error as { response?: { status?: number } }).response?.status === 404
            ? `No story for ${cveId}.`
            : 'Could not load this story.'}
        </Alert>
      )}
      {data && <StoryBody story={data} />}
    </HeroPage>
  );
};
