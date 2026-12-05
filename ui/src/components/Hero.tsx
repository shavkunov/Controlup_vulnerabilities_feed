import { Box } from '@mui/material';
import type { ReactNode } from 'react';
import { BRAND, HERO_GRADIENT } from '../theme';

const PAGE_WIDTH = 1280;
const OVERLAP = 7;

// Dark gradient band across the page; the content below starts on top of its lower edge.
export const HeroPage = ({ hero, children }: { hero: ReactNode; children: ReactNode }) => (
  <>
    <Box
      sx={{
        background: `radial-gradient(60% 120% at 88% 0%, ${BRAND.magenta}59 0%, transparent 60%), ${HERO_GRADIENT}`,
        color: '#fff',
        px: { xs: 2, md: 4 },
        pt: { xs: 3, md: 5 },
        pb: OVERLAP + 4,
      }}
    >
      <Box sx={{ maxWidth: PAGE_WIDTH, mx: 'auto' }}>{hero}</Box>
    </Box>
    <Box sx={{ px: { xs: 2, md: 4 }, pb: 6, mt: -OVERLAP }}>
      <Box sx={{ maxWidth: PAGE_WIDTH, mx: 'auto' }}>{children}</Box>
    </Box>
  </>
);
