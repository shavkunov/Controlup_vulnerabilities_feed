import { expect } from 'chai';
import request from 'supertest';
import { createApp } from '../src/app.js';

describe('GET /health', () => {
  it('returns 200 when the database answers', async () => {
    const response = await request(createApp()).get('/health');
    expect(response.status).to.equal(200);
    expect(response.body).to.deep.equal({ status: 'ok' });
  });

  it('returns the error shape with 404 for an unknown route', async () => {
    const response = await request(createApp()).get('/api/unknown');
    expect(response.status).to.equal(404);
    expect(response.body).to.deep.equal({
      code: 'NOT_FOUND',
      message: 'resource not found',
      details: {},
    });
  });
});
