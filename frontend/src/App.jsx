import { useEffect, useState } from 'react'
import { getUser, logout } from './services/authService'
// Replaces main_app/urls.py + project/urls.py for PAGES.
// Django's urls.py now only lists /api/ endpoints.
import { Route, Routes, useNavigate } from 'react-router-dom'
import Navbar from './components/Navbar'
import ProtectedRoute from './components/ProtectedRoute'
import StaffRoute from './components/StaffRoute'
import GuestRoute from './components/GuestRoute'
import Homepage from './pages/Homepage'
import SigninPage from './pages/SigninPage'
import SignupPage from './pages/SignupPage'
import Dashboard from './pages/Dashboard'
import ProjectsPage from './pages/projects/ProjectsPage'
import ProjectFormPage from './pages/projects/ProjectFormPage'
import ProjectDetailPage from './pages/projects/ProjectDetailPage'
import NewScanPage from './pages/scans/NewScanPage'
import ScanDetailPage from './pages/scans/ScanDetailPage'
import FindingDetailPage from './pages/findings/FindingDetailPage'
import SubmitFeedbackPage from './pages/feedback/SubmitFeedbackPage'
import MyFeedbackPage from './pages/feedback/MyFeedbackPage'
import HelpPage from './pages/help/HelpPage'
import AnalyticsPage from './pages/admin/AnalyticsPage'
import ProjectAnalysisPage from './pages/admin/ProjectAnalysisPage'
import CommonRisksPage from './pages/admin/CommonRisksPage'
import ScanRulesPage from './pages/admin/ScanRulesPage'
import FeedbackReviewPage from './pages/admin/FeedbackReviewPage'

function App() {
  const [user, setUser] = useState(null)
  const [loading, setLoading] = useState(true)
  const navigate = useNavigate()

  useEffect(() => {
    let active = true
    getUser()
      .then((user) => { if (active) setUser(user) })
      .catch(() => { if (active) setUser(null) })
      .finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [])

  async function handleLogout() {
    try {
      await logout()
    } catch {
      // The local tokens are cleared even when the logout request fails.
    } finally {
      setUser(null)
      navigate('/')
    }
  }

  return (
    <>
      <Navbar user={user} loading={loading} handleLogout={handleLogout} />
      <main>
        <Routes>
          <Route path="/" element={<Homepage user={user} loading={loading} />} />
          <Route path="/login" element={<GuestRoute user={user} loading={loading}><SigninPage setUser={setUser} /></GuestRoute>} />
          <Route path="/signup" element={<GuestRoute user={user} loading={loading}><SignupPage setUser={setUser} /></GuestRoute>} />
          <Route path="/dashboard" element={<ProtectedRoute user={user} loading={loading}><Dashboard user={user} /></ProtectedRoute>} />
          <Route path="/projects" element={<ProtectedRoute user={user} loading={loading}><ProjectsPage /></ProtectedRoute>} />
          <Route path="/projects/new" element={<ProtectedRoute user={user} loading={loading}><ProjectFormPage /></ProtectedRoute>} />
          <Route path="/projects/:id/edit" element={<ProtectedRoute user={user} loading={loading}><ProjectFormPage /></ProtectedRoute>} />
          <Route path="/projects/:id" element={<ProtectedRoute user={user} loading={loading}><ProjectDetailPage /></ProtectedRoute>} />
          <Route path="/projects/:id/scans/new" element={<ProtectedRoute user={user} loading={loading}><NewScanPage /></ProtectedRoute>} />
          <Route path="/scans/:id" element={<ProtectedRoute user={user} loading={loading}><ScanDetailPage /></ProtectedRoute>} />
          <Route path="/findings/:id" element={<ProtectedRoute user={user} loading={loading}><FindingDetailPage /></ProtectedRoute>} />
          <Route path="/feedback" element={<ProtectedRoute user={user} loading={loading}><SubmitFeedbackPage /></ProtectedRoute>} />
          <Route path="/feedback/mine" element={<ProtectedRoute user={user} loading={loading}><MyFeedbackPage /></ProtectedRoute>} />
          <Route path="/help" element={<ProtectedRoute user={user} loading={loading}><HelpPage /></ProtectedRoute>} />
          <Route path="/admin" element={<StaffRoute user={user} loading={loading}><AnalyticsPage /></StaffRoute>} />
          <Route path="/admin/project-analysis" element={<StaffRoute user={user} loading={loading}><ProjectAnalysisPage /></StaffRoute>} />
          <Route path="/admin/common-risks" element={<StaffRoute user={user} loading={loading}><CommonRisksPage /></StaffRoute>} />
          <Route path="/admin/rules" element={<StaffRoute user={user} loading={loading}><ScanRulesPage /></StaffRoute>} />
          <Route path="/admin/feedback" element={<StaffRoute user={user} loading={loading}><FeedbackReviewPage /></StaffRoute>} />
          <Route path="*" element={<p>Page not found.</p>} />
        </Routes>
      </main>
    </>
  )
}

export default App
