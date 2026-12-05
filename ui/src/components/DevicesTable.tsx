import {
  Alert,
  Chip,
  Link,
  Pagination,
  Skeleton,
  Stack,
  Tab,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Tabs,
  Typography,
} from '@mui/material';
import { useStoryDevices } from '../api/stories';
import type { Exposure, ExposureState } from '../api/types';
import { formatDate } from '../format';

const STATES: { value: ExposureState; label: string; hint: string }[] = [
  // Shown only when no scan has reported the CVE; listed first because it then leads.
  {
    value: 'possible',
    label: 'Possibly exposed',
    hint: 'No scan has assessed this CVE yet; these devices run an application whose name matches the affected product (versions not compared).',
  },
  {
    value: 'exposed',
    label: 'Exposed',
    hint: 'A vulnerable finding for this CVE (last known state, even if the device is stale).',
  },
  {
    value: 'fixed',
    label: 'Remediated',
    hint: 'Scanned recently and the scanner reports every finding for this CVE as remediated or resolved. The version shown can be below the fixed version NVD names.',
  },
  {
    value: 'unknown',
    label: 'Unknown',
    hint: 'Not scanned recently, so it is not known whether the device is exposed.',
  },
];

export const statesFor = (exposure: Exposure): ExposureState[] =>
  exposure.isInCatalog ? ['exposed', 'fixed', 'unknown'] : ['possible', 'unknown'];

type Props = {
  cveId: string;
  exposure: Exposure;
  state: ExposureState;
  page: number;
  staleAfterDays: number;
  onChange: (next: { state: ExposureState; page: number }) => void;
};

const countOf = (exposure: Exposure, state: ExposureState): number =>
  ({
    exposed: exposure.exposedDevices,
    fixed: exposure.fixedDevices,
    unknown: exposure.unknownDevices,
    possible: exposure.possibleDevices,
  })[state];

const DeviceRows = ({
  cveId,
  state,
  page,
  onChange,
}: Pick<Props, 'cveId' | 'state' | 'page' | 'onChange'>) => {
  const { data, isPending, isError } = useStoryDevices(cveId, { exposure: state, page });
  if (isPending) {
    return <Skeleton variant="rounded" height={160} aria-label="Loading devices" />;
  }
  if (isError) {
    return <Alert severity="error">Could not load devices.</Alert>;
  }
  if (data.data.length === 0) {
    const isPastEnd = data.pagination.totalRecords > 0;
    return (
      <Typography color="text.secondary" sx={{ py: 3, textAlign: 'center' }}>
        {isPastEnd ? 'This page is past the end of the list. ' : 'No devices in this group.'}
        {isPastEnd && (
          <Link component="button" onClick={() => onChange({ state, page: 1 })}>
            Go to page 1
          </Link>
        )}
      </Typography>
    );
  }
  return (
    <>
      <Table size="small" aria-label={`${state} devices`}>
        <TableHead>
          <TableRow>
            {['Device', 'OS', 'Applications and versions', 'Last apps report', 'Fix'].map(
              (column) => (
                <TableCell
                  key={column}
                  sx={{
                    fontSize: '0.7rem',
                    fontWeight: 700,
                    textTransform: 'uppercase',
                    color: 'text.secondary',
                  }}
                >
                  {column}
                </TableCell>
              ),
            )}
          </TableRow>
        </TableHead>
        <TableBody>
          {data.data.map((device) => (
            <TableRow key={device.deviceId} hover>
              <TableCell sx={{ fontWeight: 600 }}>{device.deviceName ?? device.deviceId}</TableCell>
              <TableCell>{device.osName ?? 'Unknown OS'}</TableCell>
              <TableCell>{device.applications.join(', ') || '—'}</TableCell>
              <TableCell>
                {device.lastAppsReport ? (
                  <time dateTime={device.lastAppsReport}>{formatDate(device.lastAppsReport)}</time>
                ) : (
                  'Never'
                )}
                {device.isStale && (
                  <Chip
                    size="small"
                    label="Stale"
                    color="warning"
                    variant="outlined"
                    sx={{ ml: 1 }}
                  />
                )}
              </TableCell>
              <TableCell>
                {state === 'exposed' && (
                  <Chip
                    size="small"
                    label={device.isRemediable ? 'Fix available' : 'No fix on device'}
                    color={device.isRemediable ? 'success' : 'default'}
                    variant="outlined"
                  />
                )}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      {data.pagination.numPages > 1 && (
        <Pagination
          count={data.pagination.numPages}
          page={page}
          onChange={(_event, next) => onChange({ state, page: next })}
          sx={{ display: 'flex', justifyContent: 'center', mt: 2 }}
        />
      )}
    </>
  );
};

export const DevicesTable = ({ cveId, exposure, state, page, staleAfterDays, onChange }: Props) => (
  <Stack spacing={1}>
    <Tabs
      value={state}
      onChange={(_event, next: ExposureState) => onChange({ state: next, page: 1 })}
      aria-label="Device exposure"
    >
      {STATES.filter((option) => statesFor(exposure).includes(option.value)).map((option) => (
        <Tab
          key={option.value}
          value={option.value}
          label={`${option.label} (${countOf(exposure, option.value)})`}
        />
      ))}
    </Tabs>
    <Typography variant="caption" color="text.secondary">
      {STATES.find((option) => option.value === state)?.hint} Stale means no apps report for{' '}
      {staleAfterDays}+ days.
    </Typography>
    <DeviceRows cveId={cveId} state={state} page={page} onChange={onChange} />
  </Stack>
);
