// Replaces dashboard.html. The original read {{ user.username }} from the template context;
// here the page asks the protected API endpoint, which proves the token works end to end.
import { useEffect, useState } from 'react'
import api from '../services/client'

export default function DashboardPage() {
  const [message, setMessage] = useState('')

  useEffect(() => {
    api.get('/dashboard/').then((res) => setMessage(res.data.message))
  }, [])

  return <h1>{message || 'Loading…'}</h1>
}
