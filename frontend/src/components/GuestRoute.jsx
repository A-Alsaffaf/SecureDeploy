// Replaces `if request.user.is_authenticated: return redirect('/dashboard')` in the original signup view.
// Logged-in users who open /login or /signup are sent to their role's dashboard.
import { Navigate } from 'react-router-dom'
import { getAuthDestination } from '../services/authRedirect'

export default function GuestRoute({ children, user, loading }) {
  if (loading) return <p>Loading…</p>
  if (user) return <Navigate to={getAuthDestination(user)} replace />
  return children
}
