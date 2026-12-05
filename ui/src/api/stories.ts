import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { apiClient } from './client';
import type {
  ExposureDevice,
  ExposureState,
  FeedSort,
  FeedWindow,
  Page,
  StoryCard,
  StoryDetail,
  StoryFilter,
  WeekSummary,
} from './types';

export type FeedParams = {
  window: FeedWindow;
  filter: StoryFilter[];
  exposure?: string;
  severity?: string;
  fix?: string;
  source?: string;
  search?: string;
  sort: FeedSort;
  page: number;
};

export const useStories = (params: FeedParams) =>
  useQuery({
    queryKey: ['stories', params],
    queryFn: async () => {
      const response = await apiClient.get<Page<StoryCard>>('/api/stories', {
        params: { ...params, filter: params.filter.join(',') || undefined },
      });
      return response.data;
    },
    placeholderData: keepPreviousData,
  });

export const useWeekSummary = () =>
  useQuery({
    queryKey: ['stories', 'summary'],
    queryFn: async () => {
      const response = await apiClient.get<WeekSummary>('/api/stories/summary');
      return response.data;
    },
  });

export const useStory = (cveId: string) =>
  useQuery({
    queryKey: ['story', cveId],
    queryFn: async () => {
      const response = await apiClient.get<StoryDetail>(`/api/stories/${cveId}`);
      return response.data;
    },
  });

export type DevicesParams = { exposure: ExposureState; page: number };

export const useStoryDevices = (cveId: string, params: DevicesParams) =>
  useQuery({
    queryKey: ['story', cveId, 'devices', params],
    queryFn: async () => {
      const response = await apiClient.get<Page<ExposureDevice>>(`/api/stories/${cveId}/devices`, {
        params: { ...params, pageSize: 20 },
      });
      return response.data;
    },
    placeholderData: keepPreviousData,
  });
