import { Chip, Link, Stack, Typography } from '@mui/material';
import type { CheckedFact } from '../api/types';
import { formatDate, publisherOf } from '../format';

const factLabel = (fact: CheckedFact): string => {
  switch (fact.factType) {
    case 'severity':
      return `Severity: ${fact.value}`;
    case 'active_exploitation':
      return 'Actively exploited';
    case 'public_poc':
      return 'Public exploit code';
    case 'fix_available':
      return 'Fix available';
  }
};

// Posts are signals: a claim shows here as verified only with the primary source and its evidence.
export const CheckedFacts = ({ facts }: { facts: CheckedFact[] }) => (
  <Stack component="ul" spacing={1.5} sx={{ m: 0, pl: 2.5 }}>
    {facts.map((fact) => (
      <li key={fact.factType}>
        <Stack direction="row" spacing={1} alignItems="center">
          <Typography variant="body2" fontWeight={600}>
            {factLabel(fact)}
          </Typography>
          <Chip
            size="small"
            label={fact.status === 'verified' ? 'Verified' : 'Unverified'}
            color={fact.status === 'verified' ? 'success' : 'default'}
            variant="outlined"
          />
        </Stack>
        <Typography variant="caption" color="text.secondary" sx={{ display: 'block' }}>
          {fact.sourceUrl ? (
            <>
              <Link href={fact.sourceUrl} target="_blank" rel="noreferrer">
                {publisherOf(fact.sourceUrl)}
              </Link>
              : {fact.evidence}
            </>
          ) : (
            'Claimed by posts; no allowed primary source confirms it yet'
          )}
          {fact.isClaimed && fact.sourceUrl ? ' · also claimed by posts' : ''} · checked{' '}
          {formatDate(fact.verifiedAt)}
        </Typography>
      </li>
    ))}
  </Stack>
);
