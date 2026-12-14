import { Navigate } from 'react-router-dom'
import { useAuth } from '../services/auth'
import ProtectedRoute from './ProtectedRoute'

export default function StaffRoute({ children }) {
  const { user } = useAuth()

  return (
    <ProtectedRoute>
      {user?.is_staff ? children : <Navigate to="/dashboard" replace />}
    </ProtectedRoute>
  )
}
