import { Chip, Stack, Typography } from '@mui/material';
import type { Badges } from '../api/types';
import { BRAND } from '../theme';
import { BoltIcon, CodeIcon, FlameIcon, GovernmentIcon, LockIcon, WarningIcon } from './Icons';

const BADGES = [
  {
    key: 'isZeroDay',
    label: 'Zero-day',
    meaning: 'attacks were already known when the flaw was published',
    Icon: BoltIcon,
    color: '#fff',
    bg: '#6B3BD1',
  },
  {
    key: 'isExploited',
    label: 'Exploited now',
    meaning: 'used in real attacks',
    Icon: FlameIcon,
    color: '#fff',
    bg: BRAND.magenta,
  },
  {
    key: 'isCritical',
    label: 'Critical',
    meaning: 'severity 9.0 or higher out of 10',
    Icon: WarningIcon,
    color: '#fff',
    bg: '#C92A0B',
  },
  {
    key: 'isKev',
    label: "On CISA's list",
    meaning: 'the US cyber security agency lists it as used in attacks',
    Icon: GovernmentIcon,
    color: '#fff',
    bg: BRAND.navy,
  },
  {
    key: 'isRansomware',
    label: 'Ransomware-linked',
    meaning: 'used in ransomware attacks, according to CISA',
    Icon: LockIcon,
    color: '#fff',
    bg: BRAND.purple,
  },
  {
    key: 'hasPublicExploit',
    label: 'Public exploit',
    meaning: 'code or a template that uses the flaw is public',
    Icon: CodeIcon,
    color: '#3D2600',
    bg: BRAND.amber,
  },
] as const;

type Props = { badges: Badges; isExplained?: boolean };

// The story page spells the badges out. The feed keeps them quiet (severity and exposure carry the
// color there), shows the meaning on hover and leaves "Critical" to the score next to it.
export const StoryBadges = ({ badges, isExplained = false }: Props) => {
  const shown = BADGES.filter(
    (badge) => badges[badge.key] && (isExplained || badge.key !== 'isCritical'),
  );
  if (shown.length === 0) {
    return null;
  }
  return (
    <Stack
      direction={isExplained ? 'column' : 'row'}
      flexWrap="wrap"
      useFlexGap
      spacing={0.75}
      aria-label="Badges"
    >
      {shown.map(({ key, label, meaning, Icon, color, bg }) => (
        <Stack key={key} direction="row" spacing={1} alignItems="center">
          <Chip
            size="small"
            label={label}
            title={meaning}
            variant={isExplained ? 'filled' : 'outlined'}
            icon={<Icon />}
            sx={{
              ...(isExplained && { color, bgcolor: bg }),
              '&& .MuiChip-icon': { color: isExplained || color !== '#fff' ? color : bg },
            }}
          />
          {isExplained && (
            <Typography variant="body2" color="text.secondary">
              {meaning}
            </Typography>
          )}
        </Stack>
      ))}
    </Stack>
  );
};
