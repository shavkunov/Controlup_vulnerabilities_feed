import { Link, Stack, Typography } from '@mui/material';
import type { StoryArtifact, StoryEvent } from '../api/types';
import { formatDate, formatEventDate, publisherOf, timeAgo } from '../format';

const DAY_MS = 86_400_000;

// The index of a feed does not date its entries: then the time is when this page noticed the change.
const isUndated = (event: StoryEvent): boolean => event.detectedAt === event.occurredAt;

// Said only when it adds something: the change reached this page more than a day after it happened.
// What a story starts with is always older than the story, and "following since" says so.
const isNoticedLate = (event: StoryEvent): boolean =>
  !['published', 'reported'].includes(event.kind) &&
  event.detectedAt !== null &&
  new Date(event.detectedAt).getTime() - new Date(event.occurredAt).getTime() > DAY_MS;

export const StoryTimeline = ({ events }: { events: StoryEvent[] }) => (
  <Stack component="ol" spacing={1.5} sx={{ m: 0, pl: 2.5 }}>
    {events.map((event) => (
      <li key={`${event.kind}-${event.occurredAt}-${event.sourceUrl}-${event.detail}`}>
        <Typography variant="body2" sx={{ fontWeight: 600, overflowWrap: 'anywhere' }}>
          <Link href={event.sourceUrl} target="_blank" rel="noreferrer" color="inherit">
            {event.detail}
          </Link>
        </Typography>
        {event.kind === 'fix_changed' && event.oldValue && (
          <Typography variant="body2" color="text.secondary" sx={{ overflowWrap: 'anywhere' }}>
            Before: {event.oldValue}
          </Typography>
        )}
        <Typography variant="caption" color="text.secondary">
          {isUndated(event) && 'Noticed '}
          <time dateTime={event.occurredAt}>{formatEventDate(event.occurredAt)}</time> ·{' '}
          {publisherOf(event.sourceUrl)} · {timeAgo(event.occurredAt)}
          {event.detectedAt && isNoticedLate(event) && ` · noticed ${formatDate(event.detectedAt)}`}
        </Typography>
      </li>
    ))}
  </Stack>
);

const ARTIFACT_KINDS: Record<StoryArtifact['kind'], string> = {
  poc: 'Exploit reference',
  metasploit: 'Metasploit module',
  nuclei: 'Nuclei template',
};

export const ArtifactList = ({ artifacts }: { artifacts: StoryArtifact[] }) => (
  <Stack component="ul" spacing={1.5} sx={{ m: 0, pl: 2.5 }}>
    {artifacts.map((artifact) => (
      <li key={artifact.url}>
        <Link
          href={artifact.url}
          target="_blank"
          rel="noreferrer"
          variant="body2"
          sx={{ overflowWrap: 'anywhere' }}
        >
          {artifact.title}
        </Link>
        <Typography variant="caption" color="text.secondary" sx={{ display: 'block' }}>
          {ARTIFACT_KINDS[artifact.kind]} · first seen here {formatDate(artifact.detectedAt)}
        </Typography>
      </li>
    ))}
  </Stack>
);
