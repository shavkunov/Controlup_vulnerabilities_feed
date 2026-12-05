import { Box, Button, Link, Stack, Typography } from '@mui/material';
import { useState } from 'react';
import type { StoryDetail } from '../api/types';
import { timeAgo } from '../format';
import { SourceLogo } from './SourceLogo';

const SHOWN_SOURCES = 10;

// News sites and CISA come first (API order); a popular CVE has hundreds of posts.
export const SourceList = ({ sources }: Pick<StoryDetail, 'sources'>) => {
  const [isExpanded, setIsExpanded] = useState(false);
  const shown = isExpanded ? sources : sources.slice(0, SHOWN_SOURCES);
  return (
    <Stack spacing={1.5} alignItems="flex-start">
      {shown.map((source) => (
        <Stack key={source.url} direction="row" spacing={1} alignItems="flex-start">
          <SourceLogo source={source.source} label={source.label} size={24} />
          <Box sx={{ minWidth: 0 }}>
            <Link
              href={source.url}
              target="_blank"
              rel="noreferrer"
              variant="body2"
              sx={{ display: 'block', overflowWrap: 'anywhere' }}
            >
              {source.title}
            </Link>
            <Typography variant="caption" color="text.secondary">
              {source.label} · {timeAgo(source.postedAt)}
            </Typography>
          </Box>
        </Stack>
      ))}
      {shown.length < sources.length && (
        <Button size="small" onClick={() => setIsExpanded(true)}>
          Show all {sources.length}
        </Button>
      )}
    </Stack>
  );
};
