import {
  Badge,
  Button,
  Chip,
  Collapse,
  Stack,
  TextField,
  ToggleButton,
  ToggleButtonGroup,
} from '@mui/material';
import { type FormEvent, useEffect, useRef, useState } from 'react';
import type { FeedParams } from '../api/stories';
import type { FeedWindow, StoryFilter } from '../api/types';
import { DevicesIcon } from './Icons';
import {
  FILTERS,
  MAX_SEARCH_LENGTH,
  NO_FILTERS,
  SELECTS,
  SELECT_NAMES,
  WINDOWS,
  hasSelectOrSearch,
} from '../feedParams';

type Props = { params: FeedParams; update: (next: Partial<FeedParams>) => void };

const SearchField = ({ params, update }: Props) => {
  const inputRef = useRef<HTMLInputElement>(null);
  const search = params.search ?? '';
  useEffect(() => {
    if (inputRef.current) {
      inputRef.current.value = search;
    }
  }, [search]);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    update({ search: inputRef.current?.value.trim() || undefined });
  };
  return (
    <form role="search" onSubmit={submit}>
      <TextField
        id="filter-search"
        size="small"
        type="search"
        label="Search"
        placeholder="CVE or product, Enter"
        defaultValue={search}
        inputRef={inputRef}
        InputLabelProps={{ shrink: true }}
        sx={{ width: 240 }}
        inputProps={{ maxLength: MAX_SEARCH_LENGTH }}
        onChange={(event) => {
          if (event.target.value === '' && search !== '') {
            update({ search: undefined });
          }
        }}
      />
    </form>
  );
};

export const FilterBar = ({ params, update }: Props) => {
  const toggle = (value: StoryFilter) =>
    update({
      filter: params.filter.includes(value)
        ? params.filter.filter((active) => active !== value)
        : [...params.filter, value],
    });
  const hasFilters = params.filter.length > 0 || hasSelectOrSearch(params);
  const activeSelects = SELECT_NAMES.filter((name) => params[name] !== undefined).length;
  const [isMoreOpen, setIsMoreOpen] = useState(activeSelects > 0);
  const isAffectedOnly = params.exposure === 'affected';
  return (
    <Stack spacing={1.5}>
      <Stack
        direction={{ xs: 'column', md: 'row' }}
        justifyContent="space-between"
        alignItems={{ xs: 'flex-start', md: 'center' }}
        gap={1.5}
      >
        <Stack
          direction="row"
          spacing={1}
          flexWrap="wrap"
          useFlexGap
          role="group"
          aria-label="Filter news"
        >
          <Chip
            label="Affects you"
            icon={<DevicesIcon />}
            clickable
            aria-pressed={isAffectedOnly}
            color="error"
            variant={isAffectedOnly ? 'filled' : 'outlined'}
            sx={{ bgcolor: isAffectedOnly ? undefined : 'background.paper', fontWeight: 600 }}
            onClick={() => update({ exposure: isAffectedOnly ? undefined : 'affected' })}
          />
          {FILTERS.map((option) => {
            const isSelected = params.filter.includes(option.value);
            return (
              <Chip
                key={option.value}
                label={option.label}
                clickable
                aria-pressed={isSelected}
                color={isSelected ? 'primary' : 'default'}
                variant={isSelected ? 'filled' : 'outlined'}
                sx={{ bgcolor: isSelected ? undefined : 'background.paper' }}
                onClick={() => toggle(option.value)}
              />
            );
          })}
        </Stack>
        <ToggleButtonGroup
          size="small"
          exclusive
          value={params.window}
          aria-label="Time window"
          color="primary"
          sx={{ bgcolor: 'background.paper', borderRadius: 50 }}
          onChange={(_event, value: FeedWindow | null) => value && update({ window: value })}
        >
          {WINDOWS.map((option) => (
            <ToggleButton
              key={option.value}
              value={option.value}
              sx={{ textTransform: 'none', px: 2, whiteSpace: 'nowrap', borderRadius: 50 }}
            >
              {option.label}
            </ToggleButton>
          ))}
        </ToggleButtonGroup>
      </Stack>
      <Stack direction="row" flexWrap="wrap" gap={1.5} alignItems="center">
        <SearchField params={params} update={update} />
        <Badge badgeContent={activeSelects} color="primary">
          <Button
            size="small"
            variant="outlined"
            aria-expanded={isMoreOpen}
            aria-controls="more-filters"
            onClick={() => setIsMoreOpen(!isMoreOpen)}
            sx={{ bgcolor: 'background.paper' }}
          >
            More filters
          </Button>
        </Badge>
        {hasFilters && (
          <Button size="small" onClick={() => update(NO_FILTERS)}>
            Clear filters
          </Button>
        )}
      </Stack>
      <Collapse in={isMoreOpen} unmountOnExit>
        <Stack id="more-filters" direction="row" flexWrap="wrap" gap={1.5}>
          {SELECT_NAMES.map((name) => (
            <TextField
              key={name}
              id={`filter-${name}`}
              select
              size="small"
              label={SELECTS[name].label}
              value={params[name] ?? ''}
              onChange={(event) => update({ [name]: event.target.value || undefined })}
              SelectProps={{ native: true }}
              sx={{ width: { xs: 'calc(50% - 6px)', sm: 'auto' } }}
              InputLabelProps={{ shrink: true }}
            >
              <option value="">Any</option>
              {Object.entries(SELECTS[name].options).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </TextField>
          ))}
        </Stack>
      </Collapse>
    </Stack>
  );
};
