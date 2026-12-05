import { Box } from '@mui/material';
import { severityOf } from './StorySignals';

const RADIUS = 24;
const LENGTH = 2 * Math.PI * RADIUS;

// Decoration: the score and its source are stated in the severity facts.
export const ScoreRing = ({ score }: { score: number | null }) => {
  const color = severityOf(score).bg;
  return (
    <Box
      component="svg"
      aria-hidden
      viewBox="0 0 60 60"
      sx={{ width: 60, height: 60, flexShrink: 0 }}
    >
      <circle cx="30" cy="30" r={RADIUS} fill="none" stroke={`${color}26`} strokeWidth="7" />
      <circle
        cx="30"
        cy="30"
        r={RADIUS}
        fill="none"
        stroke={color}
        strokeWidth="7"
        strokeLinecap="round"
        strokeDasharray={`${((score ?? 0) / 10) * LENGTH} ${LENGTH}`}
        transform="rotate(-90 30 30)"
        opacity={score === null ? 0 : 1}
      />
      <text
        x="30"
        y="30"
        textAnchor="middle"
        dominantBaseline="central"
        fontFamily="Outfit, sans-serif"
        fontSize="16"
        fontWeight="700"
        fill="currentColor"
      >
        {score === null ? '–' : score.toFixed(1)}
      </text>
    </Box>
  );
};
