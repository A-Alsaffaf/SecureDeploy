// Replaces @login_required + LOGIN_URL on the page side.
// The backend still enforces it with IsAuthenticated — this only decides what React shows.
import { Navigate, useLocation } from 'react-router-dom'

function ProtectedRoute({ children, user, loading }) {
  const location = useLocation()
  if (loading) return <p>Loading…</p>
  // `state.from` plays the role of Django's ?next= parameter
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname + location.search + location.hash }} />
  return children
}

export default ProtectedRoute
