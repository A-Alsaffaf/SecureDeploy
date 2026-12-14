// Replaces dashboard.html. The original read {{ user.username }} from the template context;
// here the page asks the protected API endpoint, which proves the token works end to end.
import { useEffect, useState } from 'react'
import { getDashboard } from '../services/dashboardService'

export default function Dashboard() {
  const [message, setMessage] = useState('')

  useEffect(() => {
    getDashboard().then((data) => setMessage(data.message))
  }, [])

  return <h1>{message || 'Loading…'}</h1>
}
