import { Navigate } from 'react-router-dom'
import ProtectedRoute from './ProtectedRoute'

export default function StaffRoute({ children, user, loading }) {

  return (
    <ProtectedRoute user={user} loading={loading}>
      {user?.is_staff ? children : <Navigate to="/dashboard" replace />}
    </ProtectedRoute>
  )
}
