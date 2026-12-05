import { Alert, Box, ButtonBase, Grid, Paper, Skeleton, Stack, Typography } from '@mui/material';
import { useWeekSummary } from '../api/stories';
import type { StoryFilter, Tally } from '../api/types';
import { BRAND } from '../theme';
import { BoltIcon, FlameIcon, NewsIcon, WarningIcon } from './Icons';

const CARDS: {
  key: 'exploited' | 'critical' | 'zeroDay' | 'all';
  label: string;
  filter?: StoryFilter;
  Icon: typeof NewsIcon;
  color: string;
}[] = [
  {
    key: 'exploited',
    label: 'Exploited',
    filter: 'exploited',
    Icon: FlameIcon,
    color: BRAND.magenta,
  },
  { key: 'critical', label: 'Critical', filter: 'critical', Icon: WarningIcon, color: '#F2640C' },
  { key: 'zeroDay', label: 'Zero-days', filter: 'zero-day', Icon: BoltIcon, color: BRAND.violet },
  { key: 'all', label: 'All news', Icon: NewsIcon, color: '#0E7FD6' },
];

type Props = {
  activeFilter?: string;
  onSelect: (filter: StoryFilter[]) => void;
};

const SummaryCard = ({
  label,
  Icon,
  color,
  tally,
  isActive,
  onClick,
}: Pick<(typeof CARDS)[number], 'label' | 'Icon' | 'color'> & {
  tally: Tally;
  isActive: boolean;
  onClick: () => void;
}) => (
  <Paper
    component={ButtonBase}
    onClick={onClick}
    aria-pressed={isActive}
    sx={{
      p: 2.5,
      width: '100%',
      display: 'block',
      textAlign: 'left',
      overflow: 'hidden',
      position: 'relative',
      borderColor: isActive ? color : 'divider',
      boxShadow: isActive ? `0 0 0 2px ${color}, 0 12px 28px ${color}40` : '0 10px 28px #081E3D1F',
      transition: 'transform 120ms',
      '&:hover': { transform: 'translateY(-2px)' },
      '&::before': {
        content: '""',
        position: 'absolute',
        inset: '0 0 auto 0',
        height: 5,
        bgcolor: color,
      },
    }}
  >
    <Stack direction="row" justifyContent="space-between" alignItems="flex-start">
      <Box>
        <Typography variant="body2" color="text.secondary" sx={{ fontWeight: 600 }}>
          {label} this week
        </Typography>
        <Typography variant="h4" component="p" sx={{ fontSize: '2.6rem', color }}>
          {tally.total}
        </Typography>
      </Box>
      <Box
        aria-hidden
        sx={{ display: 'flex', p: 1, borderRadius: '50%', color: '#fff', bgcolor: color }}
      >
        <Icon fontSize="small" />
      </Box>
    </Stack>
    <Typography
      variant="body2"
      sx={{ color: tally.inEnvironment > 0 ? 'error.main' : 'text.secondary', fontWeight: 600 }}
    >
      {tally.inEnvironment} hit your environment
    </Typography>
  </Paper>
);

export const SummaryBar = ({ activeFilter, onSelect }: Props) => {
  const { data, isPending, isError } = useWeekSummary();
  if (isError) {
    return <Alert severity="error">Could not load this week's summary.</Alert>;
  }
  return (
    <Box component="section" aria-label="This week">
      <Grid container spacing={2}>
        {CARDS.map((card) => (
          <Grid item xs={6} md={3} key={card.key}>
            {isPending ? (
              <Skeleton variant="rounded" height={132} />
            ) : (
              <SummaryCard
                label={card.label}
                Icon={card.Icon}
                color={card.color}
                tally={data[card.key]}
                isActive={activeFilter === (card.filter ?? '')}
                onClick={() => onSelect(card.filter ? [card.filter] : [])}
              />
            )}
          </Grid>
        ))}
      </Grid>
    </Box>
  );
};
