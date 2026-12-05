import { fireEvent, render, screen } from '@testing-library/react';
import { SourceList } from './SourceList';

describe('SourceList', () => {
  it('shows ten sources and the rest on request', () => {
    const sources = Array.from({ length: 12 }, (_item, index) => ({
      source: 'bluesky',
      label: 'Bluesky',
      url: `https://bsky.test/${index}`,
      title: `Post ${index}`,
      postedAt: '2026-12-01T00:00:00.000Z',
    }));
    render(<SourceList sources={sources} />);
    expect(screen.getAllByRole('link')).toHaveLength(10);
    fireEvent.click(screen.getByRole('button', { name: 'Show all 12' }));
    expect(screen.getAllByRole('link')).toHaveLength(12);
  });
});
