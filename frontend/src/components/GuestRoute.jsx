// Replaces `if request.user.is_authenticated: return redirect('/dashboard')` in the original signup view.
// Logged-in users who open /login or /signup are sent to the dashboard.
import { Navigate } from 'react-router-dom'
import { useAuth } from '../services/auth'

export default function GuestRoute({ children }) {
  const { user, loading } = useAuth()
  if (loading) return <p>Loading…</p>
  if (user) return <Navigate to="/dashboard" replace />
  return children
}
