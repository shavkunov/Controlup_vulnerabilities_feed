import { z } from 'zod';

export const MAX_PAGE_SIZE = 100;

// Spread into z.strictObject({...}) so unknown query fields are rejected.
export const paginationShape = {
  page: z.coerce.number().int().positive().default(1),
  pageSize: z.coerce
    .number()
    .int()
    .positive()
    .default(50)
    .transform((size) => Math.min(size, MAX_PAGE_SIZE)),
};

export type PageParams = { page: number; pageSize: number };

export const toOffset = ({ page, pageSize }: PageParams): number => (page - 1) * pageSize;

export const toPage = <Item>(
  data: Item[],
  totalRecords: number,
  { page, pageSize }: PageParams,
) => ({
  data,
  pagination: {
    currentPage: page,
    pageSize,
    totalRecords,
    numPages: Math.ceil(totalRecords / pageSize),
  },
});
