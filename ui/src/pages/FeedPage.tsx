import {
  Alert,
  Box,
  Button,
  Pagination,
  Paper,
  Skeleton,
  Stack,
  ToggleButton,
  ToggleButtonGroup,
  Typography,
} from '@mui/material';
import type { FeedSort } from '../api/types';
import { useStories } from '../api/stories';
import { plural } from '../format';
import { FilterBar } from '../components/FilterBar';
import { HeroPage } from '../components/Hero';
import { StoryItem } from '../components/StoryItem';
import { SummaryBar } from '../components/SummaryBar';
import { NO_FILTERS, WINDOWS, hasSelectOrSearch, useFeedParams } from '../feedParams';

const SORTS: { value: FeedSort; label: string }[] = [
  { value: 'exposure', label: 'Affects you first' },
  { value: 'newest', label: 'Newest first' },
];

const FeedList = () => {
  const { params, update } = useFeedParams();
  const { data, isPending, isError, refetch } = useStories(params);
  if (isPending) {
    return (
      <Stack spacing={2} aria-label="Loading news" aria-busy>
        {[1, 2, 3].map((key) => (
          <Skeleton key={key} variant="rounded" height={88} />
        ))}
      </Stack>
    );
  }
  if (isError) {
    return (
      <Alert severity="error" action={<Button onClick={() => refetch()}>Retry</Button>}>
        Could not load the news feed.
      </Alert>
    );
  }
  if (data.data.length === 0 && data.pagination.totalRecords > 0) {
    return (
      <Alert severity="info" action={<Button onClick={() => update({ page: 1 })}>Page 1</Button>}>
        This page is past the end of the list.
      </Alert>
    );
  }
  if (data.data.length === 0) {
    return (
      <Paper sx={{ p: 4, textAlign: 'center' }}>
        <Typography variant="h3" component="h2" gutterBottom>
          No news in this view
        </Typography>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
          Nothing matches these filters in the last{' '}
          {WINDOWS.find((option) => option.value === params.window)?.label}.
        </Typography>
        <Button variant="outlined" onClick={() => update({ ...NO_FILTERS, window: '30d' })}>
          Show all news from 30 days
        </Button>
      </Paper>
    );
  }
  return (
    <>
      <Stack direction="row" justifyContent="space-between" alignItems="center">
        <Typography variant="caption" color="text.secondary" role="status">
          {plural(data.pagination.totalRecords, 'card')}
        </Typography>
        <ToggleButtonGroup
          size="small"
          exclusive
          value={params.sort}
          aria-label="Order"
          onChange={(_event, sort: FeedSort | null) => sort && update({ sort })}
        >
          {SORTS.map((option) => (
            <ToggleButton
              key={option.value}
              value={option.value}
              sx={{ textTransform: 'none', py: 0.25, px: 1.5 }}
            >
              {option.label}
            </ToggleButton>
          ))}
        </ToggleButtonGroup>
      </Stack>
      <Box
        component="ol"
        aria-label={
          params.sort === 'exposure'
            ? 'News, what affects you first'
            : 'News timeline, newest first'
        }
        sx={{ p: 0, m: 0 }}
      >
        {data.data.map((story) => (
          <StoryItem key={story.cveId} story={story} />
        ))}
      </Box>
      {data.pagination.numPages > 1 && (
        <Pagination
          count={data.pagination.numPages}
          page={params.page}
          onChange={(_event, page) => update({ page })}
          sx={{ display: 'flex', justifyContent: 'center' }}
        />
      )}
    </>
  );
};

export const FeedPage = () => {
  const { params, update } = useFeedParams();
  const isWeekView = params.window === '7d' && !hasSelectOrSearch(params);
  return (
    <HeroPage hero={<Typography variant="h1">Vulnerability News</Typography>}>
      <Stack spacing={2}>
        <SummaryBar
          activeFilter={isWeekView ? params.filter.join() : undefined}
          onSelect={(filter) => update({ ...NO_FILTERS, filter, window: '7d' })}
        />
        <FilterBar params={params} update={update} />
        <FeedList />
      </Stack>
    </HeroPage>
  );
};
