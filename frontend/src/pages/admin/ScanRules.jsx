import { useEffect, useState } from 'react'
import { createScanRule, deleteScanRule, fetchScanRules, updateScanRule } from '../../services/ScanRuleServices'
import { toolName } from '../../services/ScanServices'
import ErrorList from '../../components/ErrorList'

// Display only: the server enforces the same limit (Celery soft limit - 30 s).
const TIME_BUDGET = 570
const TOOLS = ['semgrep', 'trufflehog', 'trivy', 'clamav']
const LEVELS = [{ value: 'basic', label: 'Basic' }, { value: 'advanced', label: 'Advanced' }]
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']
const NEW_RULE = { tool: 'semgrep', level: 'basic', enabled: true, timeout_seconds: 60, min_severity: 'info' }

function ruleData(rule) {
  return { enabled: rule.enabled, timeout_seconds: Number(rule.timeout_seconds), min_severity: rule.min_severity }
}

function SeveritySelect({ id, value, onChange, disabled }) {
  return (
    <select id={id} name="min_severity" value={value} onChange={onChange} disabled={disabled}>
      {SEVERITIES.map((severity) => <option key={severity} value={severity}>{severity}</option>)}
    </select>
  )
}

function ScanRuleRow({ rule, onSaved, onDeleted }) {
  const [editing, setEditing] = useState(false)
  const [formData, setFormData] = useState(ruleData(rule))
  const [busy, setBusy] = useState(false)
  const [errors, setErrors] = useState(null)

  async function save(data) {
    setBusy(true)
    setErrors(null)
    try {
      const saved = await updateScanRule(rule.id, data)
      onSaved(saved)
      setFormData(ruleData(saved))
      setEditing(false)
    } catch (error) {
      setErrors(error.response?.data || 'Unable to save the rule. Please try again.')
    } finally {
      setBusy(false)
    }
  }

  async function handleDelete() {
    if (!window.confirm(`Delete the ${rule.tool} rule for ${rule.level} scans?`)) return
    setBusy(true)
    setErrors(null)
    try {
      await deleteScanRule(rule.id)
      onDeleted(rule.id)
    } catch (error) {
      setErrors(error.response?.data || 'Unable to delete the rule. Please try again.')
      setBusy(false)
    }
  }

  function handleChange(event) {
    const { name, type, checked, value } = event.target
    setFormData({ ...formData, [name]: type === 'checkbox' ? checked : value })
  }

  function handleCancel() {
    setFormData(ruleData(rule))
    setErrors(null)
    setEditing(false)
  }

  const prefix = `rule-${rule.id}`

  return (
    <>
      <tr>
        <td>{toolName(rule.tool)}</td>
        {editing ? (
          <>
            <td>
              <input id={`${prefix}-enabled`} name="enabled" type="checkbox" aria-label="Enabled"
                checked={formData.enabled} onChange={handleChange} disabled={busy} />
            </td>
            <td>
              <input id={`${prefix}-timeout`} name="timeout_seconds" type="number" min="30" max="900"
                aria-label="Timeout in seconds" value={formData.timeout_seconds} onChange={handleChange} disabled={busy} />
            </td>
            <td>
              <SeveritySelect id={`${prefix}-severity`} value={formData.min_severity} onChange={handleChange} disabled={busy} />
            </td>
            <td>
              <button type="button" onClick={() => save(ruleData(formData))} disabled={busy}>{busy ? 'Saving...' : 'Save'}</button>{' '}
              <button type="button" onClick={handleCancel} disabled={busy}>Cancel</button>
            </td>
          </>
        ) : (
          <>
            <td>{rule.enabled ? 'Yes' : 'No'}</td>
            <td>{rule.timeout_seconds}</td>
            <td>{rule.min_severity}</td>
            <td>
              <button type="button" onClick={() => save({ ...ruleData(rule), enabled: !rule.enabled })} disabled={busy}>
                {rule.enabled ? 'Turn off' : 'Turn on'}
              </button>{' '}
              <button type="button" onClick={() => setEditing(true)} disabled={busy}>Edit</button>{' '}
              <button type="button" onClick={handleDelete} disabled={busy}>Delete</button>
            </td>
          </>
        )}
      </tr>
      {errors && (
        <tr>
          <td colSpan="5"><ErrorList errors={errors} /></td>
        </tr>
      )}
    </>
  )
}

function CreateRuleForm({ onCreated }) {
  const [formData, setFormData] = useState(NEW_RULE)
  const [sending, setSending] = useState(false)
  const [errors, setErrors] = useState(null)

  function handleChange(event) {
    const { name, type, checked, value } = event.target
    setErrors(null)
    setFormData({ ...formData, [name]: type === 'checkbox' ? checked : value })
  }

  async function handleSubmit(event) {
    event.preventDefault()
    setSending(true)
    setErrors(null)
    try {
      const rule = await createScanRule({ ...formData, timeout_seconds: Number(formData.timeout_seconds) })
      onCreated(rule)
      setFormData(NEW_RULE)
    } catch (error) {
      setErrors(error.response?.data || 'Unable to create the rule. Please try again.')
    } finally {
      setSending(false)
    }
  }

  return (
    <form onSubmit={handleSubmit}>
      <div>
        <label htmlFor="new-rule-tool">Tool</label>
        <select id="new-rule-tool" name="tool" value={formData.tool} onChange={handleChange} disabled={sending}>
          {TOOLS.map((tool) => <option key={tool} value={tool}>{toolName(tool)}</option>)}
        </select>
      </div>
      <div>
        <label htmlFor="new-rule-level">Level</label>
        <select id="new-rule-level" name="level" value={formData.level} onChange={handleChange} disabled={sending}>
          {LEVELS.map(({ value, label }) => <option key={value} value={value}>{label}</option>)}
        </select>
      </div>
      <fieldset disabled={sending}>
        <div>
          <input id="new-rule-enabled" name="enabled" type="checkbox" checked={formData.enabled} onChange={handleChange} />
          <label htmlFor="new-rule-enabled">Enabled</label>
        </div>
      </fieldset>
      <div>
        <label htmlFor="new-rule-timeout">Timeout (seconds, 30 to 900)</label>
        <input id="new-rule-timeout" name="timeout_seconds" type="number" min="30" max="900"
          value={formData.timeout_seconds} onChange={handleChange} disabled={sending} required />
      </div>
      <div>
        <label htmlFor="new-rule-severity">Minimum severity</label>
        <SeveritySelect id="new-rule-severity" value={formData.min_severity} onChange={handleChange} disabled={sending} />
      </div>
      <ErrorList errors={errors} />
      <div>
        <button type="submit" disabled={sending}>{sending ? 'Creating...' : 'Create rule'}</button>
      </div>
    </form>
  )
}

function ScanRules() {
  const [rules, setRules] = useState([])
  const [loading, setLoading] = useState(true)
  const [errors, setErrors] = useState(null)
  const [reload, setReload] = useState(0)

  useEffect(() => {
    let active = true
    setLoading(true)
    setErrors(null)
    async function getRules() {
      try {
        const data = await fetchScanRules()
        if (active) setRules(data)
      } catch (error) {
        if (active) setErrors(error.response?.data || 'Unable to load scan rules. Please try again.')
      } finally {
        if (active) setLoading(false)
      }
    }
    getRules()
    return () => {
      active = false
    }
  }, [reload])

  function handleSaved(saved) {
    setRules((prev) => prev.map((rule) => (rule.id === saved.id ? saved : rule)))
  }

  function handleDeleted(ruleId) {
    setRules((prev) => prev.filter((rule) => rule.id !== ruleId))
  }

  return (
    <section>
      <h1>Scan rules</h1>
      {loading ? <p role="status">Loading scan rules...</p> : errors ? (
        <>
          <ErrorList errors={errors} />
          <button type="button" onClick={() => setReload(reload + 1)}>Try again</button>
        </>
      ) : (
        <>
          {LEVELS.map(({ value, label }) => {
            const levelRules = rules.filter((rule) => rule.level === value)
            const enabled = levelRules.filter((rule) => rule.enabled)
            const total = enabled.reduce((sum, rule) => sum + rule.timeout_seconds, 0)
            return (
              <section key={value} aria-labelledby={`rules-${value}-title`}>
                <h2 id={`rules-${value}-title`}>{label}</h2>
                <p className={total > TIME_BUDGET ? 'error' : undefined}>
                  Total enabled timeout: {total} / {TIME_BUDGET} s
                </p>
                {enabled.length === 0 && <p className="warning">No tools enabled: scans at this level will fail.</p>}
                {levelRules.length === 0 ? <p>No rules for this level yet.</p> : (
                  <table>
                    <thead>
                      <tr>
                        <th scope="col">Tool</th><th scope="col">Enabled</th><th scope="col">Timeout (s)</th>
                        <th scope="col">Min. severity</th><th scope="col">Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {levelRules.map((rule) => (
                        <ScanRuleRow key={rule.id} rule={rule} onSaved={handleSaved} onDeleted={handleDeleted} />
                      ))}
                    </tbody>
                  </table>
                )}
              </section>
            )
          })}
          <section aria-labelledby="new-rule-title">
            <h2 id="new-rule-title">New rule</h2>
            <CreateRuleForm onCreated={(rule) => setRules((prev) => [...prev, rule])} />
          </section>
        </>
      )}
    </section>
  )
}

export default ScanRules
