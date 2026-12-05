import { Navigate, Route, Routes } from 'react-router-dom';
import { AppShell } from './components/AppShell';
import { FeedPage } from './pages/FeedPage';
import { StoryPage } from './pages/StoryPage';

export default function App() {
  return (
    <AppShell>
      <Routes>
        <Route path="/" element={<Navigate to="/news" replace />} />
        <Route path="/news" element={<FeedPage />} />
        <Route path="/news/:cveId" element={<StoryPage />} />
        <Route path="*" element={<Navigate to="/news" replace />} />
      </Routes>
    </AppShell>
  );
}
