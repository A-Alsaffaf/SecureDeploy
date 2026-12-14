// Replaces main_app/urls.py + project/urls.py for PAGES.
// Django's urls.py now only lists /api/ endpoints.
import { Route, Routes } from 'react-router-dom'
import NavBar from './components/NavBar'
import ProtectedRoute from './components/ProtectedRoute'
import StaffRoute from './components/StaffRoute'
import GuestRoute from './components/GuestRoute'
import HomePage from './pages/HomePage'
import LoginPage from './pages/LoginPage'
import SignUpPage from './pages/SignUpPage'
import DashboardPage from './pages/DashboardPage'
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

export default function App() {
  return (
    <>
      <NavBar />
      <main>
        <Routes>
          <Route path="/" element={<HomePage />} />
          <Route path="/login" element={<GuestRoute><LoginPage /></GuestRoute>} />
          <Route path="/signup" element={<GuestRoute><SignUpPage /></GuestRoute>} />
          <Route path="/dashboard" element={<ProtectedRoute><DashboardPage /></ProtectedRoute>} />
          <Route path="/projects" element={<ProtectedRoute><ProjectsPage /></ProtectedRoute>} />
          <Route path="/projects/new" element={<ProtectedRoute><ProjectFormPage /></ProtectedRoute>} />
          <Route path="/projects/:id/edit" element={<ProtectedRoute><ProjectFormPage /></ProtectedRoute>} />
          <Route path="/projects/:id" element={<ProtectedRoute><ProjectDetailPage /></ProtectedRoute>} />
          <Route path="/projects/:id/scans/new" element={<ProtectedRoute><NewScanPage /></ProtectedRoute>} />
          <Route path="/scans/:id" element={<ProtectedRoute><ScanDetailPage /></ProtectedRoute>} />
          <Route path="/findings/:id" element={<ProtectedRoute><FindingDetailPage /></ProtectedRoute>} />
          <Route path="/feedback" element={<ProtectedRoute><SubmitFeedbackPage /></ProtectedRoute>} />
          <Route path="/feedback/mine" element={<ProtectedRoute><MyFeedbackPage /></ProtectedRoute>} />
          <Route path="/help" element={<ProtectedRoute><HelpPage /></ProtectedRoute>} />
          <Route path="/admin" element={<StaffRoute><AnalyticsPage /></StaffRoute>} />
          <Route path="/admin/project-analysis" element={<StaffRoute><ProjectAnalysisPage /></StaffRoute>} />
          <Route path="/admin/common-risks" element={<StaffRoute><CommonRisksPage /></StaffRoute>} />
          <Route path="/admin/rules" element={<StaffRoute><ScanRulesPage /></StaffRoute>} />
          <Route path="/admin/feedback" element={<StaffRoute><FeedbackReviewPage /></StaffRoute>} />
          <Route path="*" element={<p>Page not found.</p>} />
        </Routes>
      </main>
    </>
  )
}
