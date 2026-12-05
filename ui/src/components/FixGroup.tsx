import { Box, Link, Typography } from '@mui/material';
import { Link as RouterLink } from 'react-router-dom';
import type { FixMember, StoryCard } from '../api/types';

// The API folds stories of one product and fixing release into one card; the card says so.
export const groupOf = (story: StoryCard) => {
  const count = story.sameFix?.length ?? 0;
  const [fix] = story.severity.fixedVersions;
  if (count < 2 || !story.productName || !fix) {
    return null;
  }
  return {
    headline: `${count} ${story.productName} vulnerabilities, all fixed in ${fix}`,
    groupedBy: 'Grouped by product and fix release',
  };
};

export const FixGroupList = ({ members }: { members: FixMember[] }) => (
  <Box component="ul" aria-label="Vulnerabilities in this group" sx={{ m: 0, p: 0 }}>
    {members.map((member) => (
      <Box
        component="li"
        key={member.cveId}
        sx={{
          listStyle: 'none',
          display: 'grid',
          gridTemplateColumns: '9.5rem 2.5rem 1fr',
          columnGap: 1,
          alignItems: 'baseline',
          py: 0.75,
          borderTop: 1,
          borderColor: 'divider',
        }}
      >
        <Link href={member.nvd} target="_blank" rel="noreferrer" sx={{ fontFamily: 'monospace' }}>
          {member.cveId}
        </Link>
        <Typography variant="body2" color="text.secondary" title="CVSS score, from NVD">
          {member.cvssScore ?? '–'}
        </Typography>
        <Typography variant="body2">
          <Link component={RouterLink} to={`/news/${member.cveId}`} color="inherit">
            {member.headline}
          </Link>
          {member.isExploited && (
            <Box component="span" sx={{ color: 'error.main', fontWeight: 600 }}>
              {' · Exploited'}
            </Box>
          )}
        </Typography>
      </Box>
    ))}
  </Box>
);
