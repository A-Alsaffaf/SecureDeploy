import { useEffect, useState } from 'react'
import { getUser, logout, getAuthDestination } from './services/AuthServices'
import { Navigate, Route, Routes, useLocation, useNavigate } from 'react-router'
import Navbar from './components/Navbar'
import ChatWidget from './components/common/ChatWidget'
import Homepage from './pages/Homepage'
import SignIn from './pages/auth/SignIn'
import SignUp from './pages/auth/SignUp'
import Dashboard from './pages/Dashboard'
import ProjectsList from './pages/projects/ProjectsList'
import CreateProject from './pages/projects/CreateProject'
import EditProject from './pages/projects/EditProject'
import ProjectDetails from './pages/projects/ProjectDetails'
import CreateScan from './pages/scans/CreateScan'
import ScanDetails from './pages/scans/ScanDetails'
import FindingDetails from './pages/findings/FindingDetails'
import SubmitFeedback from './pages/feedback/SubmitFeedback'
import MyFeedback from './pages/feedback/MyFeedback'
import Help from './pages/help/Help'
import AdminDashboard from './pages/admin/AdminDashboard'
import ProjectAnalysis from './pages/admin/ProjectAnalysis'
import CommonRisks from './pages/admin/CommonRisks'
import ScanRules from './pages/admin/ScanRules'
import FeedbackReview from './pages/admin/FeedbackReview'
import PageNotFound from './pages/PageNotFound'

// Logged-in user pages that show the chat widget (not /help, public or admin pages).
const CHAT_PATHS = ['/dashboard', '/projects', '/scans', '/findings', '/feedback']

function App() {
  const [user, setUser] = useState(null)
  const [loading, setLoading] = useState(true)
  const navigate = useNavigate()
  const location = useLocation()
  const from = location.pathname + location.search + location.hash
  const signInRedirect = <Navigate to="/login" replace state={{ from }} />
  const showChat = !loading && user && !user.is_staff
    && CHAT_PATHS.some((path) => location.pathname === path || location.pathname.startsWith(`${path}/`))

  useEffect(() => {
    let active = true

    async function getCurrentUser() {
      try {
        const response = await getUser()
        if (active) setUser(response)
      } catch {
        if (active) setUser(null)
      } finally {
        if (active) setLoading(false)
      }
    }

    getCurrentUser()
    return () => {
      active = false
    }
  }, [])

  async function handleLogout() {
    try {
      await logout()
    } catch {
      // Logout clears the saved tokens even if the server is unavailable.
    } finally {
      setUser(null)
      navigate('/')
    }
  }

  return (
    <>
      <Navbar user={user} loading={loading} handleLogout={handleLogout} />
      <main>
        {loading ? <p role="status">Loading...</p> : (
          <Routes>
            <Route path="/" element={<Homepage user={user} loading={loading} />} />
            <Route
              path="/login"
              element={user ? <Navigate to={getAuthDestination(user, location.state?.from)} replace /> : <SignIn setUser={setUser} />}
            />
            <Route
              path="/signup"
              element={user ? <Navigate to={getAuthDestination(user, location.state?.from)} replace /> : <SignUp setUser={setUser} />}
            />
            <Route
              path="/dashboard"
              element={user ? <Dashboard user={user} /> : signInRedirect}
            />
            <Route
              path="/projects"
              element={user ? <ProjectsList /> : signInRedirect}
            />
            <Route
              path="/projects/new"
              element={user ? <CreateProject /> : signInRedirect}
            />
            <Route
              path="/projects/:projectId/edit"
              element={user ? <EditProject /> : signInRedirect}
            />
            <Route
              path="/projects/:projectId"
              element={user ? <ProjectDetails /> : signInRedirect}
            />
            <Route
              path="/projects/:projectId/scans/new"
              element={user ? <CreateScan /> : signInRedirect}
            />
            <Route
              path="/scans/:scanId"
              element={user ? <ScanDetails /> : signInRedirect}
            />
            <Route
              path="/findings/:findingId"
              element={user ? <FindingDetails key={location.pathname} /> : signInRedirect}
            />
            <Route
              path="/feedback"
              element={user ? <SubmitFeedback /> : signInRedirect}
            />
            <Route
              path="/feedback/mine"
              element={user ? <MyFeedback /> : signInRedirect}
            />
            <Route
              path="/help"
              element={user ? <Help /> : signInRedirect}
            />
            <Route
              path="/admin"
              element={user ? (user.is_staff ? <AdminDashboard /> : <Navigate to="/dashboard" replace />) : signInRedirect}
            />
            <Route
              path="/admin/project-analysis"
              element={user ? (user.is_staff ? <ProjectAnalysis /> : <Navigate to="/dashboard" replace />) : signInRedirect}
            />
            <Route
              path="/admin/common-risks"
              element={user ? (user.is_staff ? <CommonRisks /> : <Navigate to="/dashboard" replace />) : signInRedirect}
            />
            <Route
              path="/admin/rules"
              element={user ? (user.is_staff ? <ScanRules /> : <Navigate to="/dashboard" replace />) : signInRedirect}
            />
            <Route
              path="/admin/feedback"
              element={user ? (user.is_staff ? <FeedbackReview /> : <Navigate to="/dashboard" replace />) : signInRedirect}
            />
            <Route path="*" element={<PageNotFound />} />
          </Routes>
        )}
      </main>
      {showChat && <ChatWidget />}
    </>
  )
}

export default App
