import { Navigate, Route, Routes, useLocation } from 'react-router-dom';
import TopBar from './components/TopBar.jsx';
import { useAuth } from './lib/auth.jsx';
import AuditLog from './pages/AuditLog.jsx';
import History from './pages/History.jsx';
import Login from './pages/Login.jsx';
import Result from './pages/Result.jsx';
import Scan from './pages/Scan.jsx';
import TrustedVersions from './pages/TrustedVersions.jsx';

export default function App() {
  const { user } = useAuth();
  const location = useLocation();
  if (!user) {
    return (
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route path="*" element={<Navigate to="/login" replace state={{ from: location.pathname }} />} />
      </Routes>
    );
  }
  return (
    <div className="min-h-dvh">
      <TopBar />
      <main className="mx-auto w-full max-w-[1200px] px-4 pb-24 pt-8 sm:px-8 sm:pt-10">
        <Routes>
          <Route path="/scan" element={<Scan />} />
          <Route path="/results/:jobId" element={<Result />} />
          <Route path="/history" element={<History />} />
          <Route path="/trusted" element={<TrustedVersions />} />
          <Route path="/audit" element={<AuditLog />} />
          <Route path="/baselines" element={<Navigate to="/trusted" replace />} />
          <Route path="/chain" element={<Navigate to="/audit" replace />} />
          <Route path="/login" element={<Navigate to={location.state?.from || '/scan'} replace />} />
          <Route path="*" element={<Navigate to="/scan" replace />} />
        </Routes>
      </main>
    </div>
  );
}
