// Replaces `if request.user.is_authenticated: return redirect('/dashboard')` in the original signup view.
// Logged-in users who open /login or /signup are sent to their role's dashboard.
import { Navigate, useLocation } from 'react-router-dom'
import { getAuthDestination } from '../services/authService'

function GuestRoute({ children, user, loading }) {
  const location = useLocation()
  if (loading) return <p>Loading…</p>
  if (user) return <Navigate to={getAuthDestination(user, location.state?.from)} replace />
  return children
}

export default GuestRoute
