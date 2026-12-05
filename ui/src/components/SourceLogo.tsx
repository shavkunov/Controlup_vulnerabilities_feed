import { Avatar } from '@mui/material';

const SOURCE_DOMAINS: Record<string, string> = {
  'cisa-kev': 'cisa.gov',
  thehackernews: 'thehackernews.com',
  securityweek: 'securityweek.com',
  hackernews: 'news.ycombinator.com',
  bluesky: 'bsky.app',
};

// Favicons come from the source's own domain via Google's favicon service; initials if it fails.
export const SourceLogo = ({
  source,
  label,
  size = 28,
}: {
  source: string;
  label: string;
  size?: number;
}) => {
  const domain = SOURCE_DOMAINS[source];
  return (
    <Avatar
      variant="rounded"
      alt={`${label} logo`}
      src={domain ? `https://www.google.com/s2/favicons?domain=${domain}&sz=64` : undefined}
      sx={{
        width: size,
        height: size,
        fontSize: size * 0.45,
        bgcolor: 'grey.200',
        color: 'text.primary',
        border: 1,
        borderColor: 'divider',
      }}
    >
      {label.slice(0, 2)}
    </Avatar>
  );
};
