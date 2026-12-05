import { Box, Stack, Tab, Tabs, Tooltip, Typography } from '@mui/material';
import type { ReactNode } from 'react';
import { ACCENT_GRADIENT, BRAND } from '../theme';
import { AppsIcon, DevicesIcon, NewsIcon, ShieldIcon } from './Icons';

const RAIL_ITEMS = [
  { label: 'Compliance', Icon: ShieldIcon, isActive: false },
  { label: 'Devices', Icon: DevicesIcon, isActive: false },
  { label: 'Apps', Icon: AppsIcon, isActive: false },
  { label: 'Vulnerability News', Icon: NewsIcon, isActive: true },
];

// The rest of the product is out of scope; its tabs are shown disabled so the page sits in context.
const PRODUCT_TABS = ['Overview', 'Issues', 'Devices', 'Apps', 'Templates', 'Vulnerability News'];

const Logo = () => (
  <Box aria-hidden sx={{ display: 'flex', alignItems: 'flex-end', gap: '2px', height: 18, mb: 3 }}>
    {[6, 10, 14, 18].map((height) => (
      <Box
        key={height}
        sx={{
          width: 4,
          height,
          background: 'linear-gradient(0deg, ' + BRAND.magenta + ', ' + BRAND.amber + ')',
          borderRadius: '1px',
        }}
      />
    ))}
  </Box>
);

export const AppShell = ({ children }: { children: ReactNode }) => (
  <Box sx={{ display: 'flex', minHeight: '100vh' }}>
    <Box
      component="nav"
      aria-label="Product navigation"
      sx={{ width: 56, flexShrink: 0, bgcolor: BRAND.navy, color: '#fff', py: 2 }}
    >
      <Stack alignItems="center" spacing={2.5}>
        <Logo />
        {RAIL_ITEMS.map(({ label, Icon, isActive }) => (
          <Tooltip key={label} title={label} placement="right">
            <Box
              aria-label={label}
              aria-current={isActive ? 'page' : undefined}
              sx={{
                p: 0.75,
                borderRadius: 1,
                display: 'flex',
                opacity: isActive ? 1 : 0.55,
                bgcolor: isActive ? BRAND.magenta : 'transparent',
              }}
            >
              <Icon fontSize="small" />
            </Box>
          </Tooltip>
        ))}
      </Stack>
    </Box>
    <Box sx={{ flexGrow: 1, minWidth: 0 }}>
      <Box component="header" sx={{ bgcolor: BRAND.navy, color: '#fff', px: { xs: 2, md: 4 } }}>
        <Stack direction="row" alignItems="center" spacing={4} sx={{ minHeight: 60 }}>
          <Typography component="p" variant="h3" sx={{ whiteSpace: 'nowrap' }}>
            ControlUp for Compliance
          </Typography>
          <Tabs
            value="Vulnerability News"
            aria-label="Compliance sections"
            variant="scrollable"
            TabIndicatorProps={{ sx: { height: 4, borderRadius: 2, background: ACCENT_GRADIENT } }}
          >
            {PRODUCT_TABS.map((tab) => (
              <Tab
                key={tab}
                label={tab}
                value={tab}
                disabled={tab !== 'Vulnerability News'}
                sx={{
                  fontWeight: tab === 'Vulnerability News' ? 700 : 400,
                  minHeight: 60,
                  '&.Mui-selected': { color: '#fff' },
                  '&.Mui-disabled': { color: '#A9B7D0' },
                }}
              />
            ))}
          </Tabs>
        </Stack>
      </Box>
      <Box component="main">{children}</Box>
    </Box>
  </Box>
);
