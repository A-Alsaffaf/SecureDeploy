import { useParams } from 'react-router-dom'

export default function ProjectFormPage() {
  const { id } = useParams()

  return (
    <section>
      <h1>{id ? 'Edit project' : 'Create project'}</h1>
      <p>The project form will appear here.</p>
    </section>
  )
}
