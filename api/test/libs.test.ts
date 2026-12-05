import { expect } from 'chai';
import { z } from 'zod';
import { AppError, parseInput } from '../src/libs/errors.js';
import { sanitize } from '../src/libs/logger.js';
import { paginationShape } from '../src/libs/pagination.js';

describe('pagination', () => {
  const query = z.strictObject(paginationShape);

  it('caps pageSize at 100', () => {
    expect(query.parse({ pageSize: '500' })).to.deep.equal({
      page: 1,
      pageSize: 100,
    });
  });

  it('rejects non-positive pageSize and unknown fields with 400', () => {
    for (const input of [{ pageSize: '0' }, { page: '1', sort: 'x' }]) {
      expect(() => parseInput(query, input, 'INVALID_QUERY'))
        .to.throw(AppError)
        .with.property('status', 400);
    }
  });
});

describe('logger sanitize', () => {
  it('redacts secrets, survives cycles and bounds breadth', () => {
    const cyclic: Record<string, unknown> = {
      authorization: 'Bearer x',
      apiKey: 'k',
    };
    cyclic.self = cyclic;
    cyclic.list = Array.from({ length: 60 }, (_item, index) => index);
    const result = sanitize(cyclic) as Record<string, unknown>;
    expect(result.authorization).to.equal('[REDACTED]');
    expect(result.apiKey).to.equal('[REDACTED]');
    expect(result.self).to.equal('[Circular]');
    expect(result.list).to.have.length(51);
    expect(() => JSON.stringify(result)).not.to.throw();
  });
});
