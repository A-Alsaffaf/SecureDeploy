// DRF returns validation errors as {field: ["message", ...]} — this shows them,
// like {{ form.errors }} did in the templates.
function ErrorList({ errors }) {
  if (!errors) return null
  if (typeof errors === 'string') return <p className="error">{errors}</p>
  return (
    <ul className="error">
      {Object.entries(errors).map(([field, msgs]) => (
        <li key={field}>
          {field !== 'detail' && field !== 'non_field_errors' && <strong>{field}: </strong>}
          {[].concat(msgs).join(' ')}
        </li>
      ))}
    </ul>
  )
}

export default ErrorList
