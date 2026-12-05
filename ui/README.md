# UI

React 18 + MUI 5 page on port 5173 (Vite). Vite proxies `/api` and `/health` to the API.

## Layout

- `src/pages/`: `FeedPage.tsx` (the news feed) and `StoryPage.tsx` (one story with its devices).
- `src/components/`: cards, filters, exposure box, devices table.
- `src/api/`: one TanStack Query hook per endpoint (`stories.ts`) and the response types.

## Commands

Run inside the container (`docker compose exec ui ...`):

```bash
npm test           # Jest + Testing Library
npm run lint       # ESLint + Prettier
npm run typecheck
```
