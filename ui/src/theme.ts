import { createTheme } from '@mui/material';

// Colours measured on controlup.com (Endpoint Compliance): navy to purple hero, magenta, amber.
export const BRAND = {
  navy: '#081E3D',
  navyText: '#0C182E',
  purple: '#442B6F',
  violet: '#7C4DDB',
  magenta: '#E60060',
  amber: '#FFB800',
  blue: '#209FFC',
  mist: '#F7FBFF',
};

export const HERO_GRADIENT = `linear-gradient(172deg, ${BRAND.navy} 25%, ${BRAND.purple} 100%)`;
export const ACCENT_GRADIENT = `linear-gradient(90deg, ${BRAND.magenta}, ${BRAND.amber})`;
// The site's typeface (Cosmica) is licensed; Outfit is a close free geometric face.
const HEADING_FONT = 'Outfit, Figtree, Helvetica, Arial, sans-serif';

export const theme = createTheme({
  palette: {
    primary: { main: BRAND.magenta },
    secondary: { main: BRAND.purple },
    info: { main: '#1464C0' },
    error: { main: '#D3123F' },
    text: { primary: BRAND.navyText, secondary: '#51607A' },
    divider: '#E1E8F3',
    background: { default: BRAND.mist, paper: '#FFFFFF' },
  },
  shape: { borderRadius: 12 },
  typography: {
    fontFamily: 'Figtree, Helvetica, Arial, sans-serif',
    h1: { fontFamily: HEADING_FONT, fontSize: '2.4rem', fontWeight: 600, lineHeight: 1.15 },
    h2: { fontFamily: HEADING_FONT, fontSize: '1.3rem', fontWeight: 600, lineHeight: 1.25 },
    h3: { fontFamily: HEADING_FONT, fontSize: '1.1rem', fontWeight: 600 },
    h4: { fontFamily: HEADING_FONT, fontSize: '1.5rem', fontWeight: 700, lineHeight: 1.2 },
  },
  components: {
    MuiPaper: { defaultProps: { variant: 'outlined' } },
    MuiLink: { defaultProps: { color: 'info.main' } },
    MuiButton: {
      defaultProps: { disableElevation: true },
      styleOverrides: { root: { textTransform: 'none', borderRadius: 50, fontWeight: 600 } },
    },
    MuiTab: { styleOverrides: { root: { textTransform: 'none', minWidth: 0 } } },
    MuiChip: { styleOverrides: { root: { fontWeight: 600 } } },
  },
});
