import { useRef, useState } from 'react'
import useApi from '../hooks/useApi.js'
import { postJson } from '../services/apiClient.js'
import './Integration.css'
import './YaraRulesPage.css'

const endpoint = '/forensics/rules'
const sample = `rule Lab_Marker
{
    meta:
        description = "Harmless training marker"
    strings:
        $marker = "LAB_MARKER_2026"
    condition:
        $marker
}`

export default function YaraRulesPage() {
  const [revision, setRevision] = useState(0)
  const { data, loading, error } = useApi(endpoint, revision)
  const [draft, setDraft] = useState(null)
  const [pending, setPending] = useState(false)
  const [failure, setFailure] = useState('')
  const [notice, setNotice] = useState('')
  const dialog = useRef(null)
  const inventory = data?.yara

  function edit(rule) {
    setFailure('')
    setNotice('')
    setDraft(rule)
    dialog.current.showModal()
  }

  async function save(rule) {
    setPending(true)
    setFailure('')
    setNotice('')
    try {
      const response = await postJson(endpoint, {
        revision: inventory.revision, base_id: inventory.base_id,
        name: rule.name, text: rule.text, enabled: rule.enabled,
      })
      dialog.current.close()
      setNotice(`Saved. ${response.yara.compiled_rules} rules enabled for new scans.`)
      setRevision(value => value + 1)
    } catch (err) {
      setFailure(err.message)
    } finally {
      setPending(false)
    }
  }

  return <div className="page integration-page yara-page">
    <header className="integration-controls">
      <h1>YARA rules</h1>
      <button disabled={loading || pending} onClick={() => {
        setFailure(''); setNotice(''); setRevision(value => value + 1)
      }}>Reload list</button>
      <button className="yara-primary" disabled={!inventory || pending}
        onClick={() => edit({ text: sample, enabled: true })}>Add rule</button>
    </header>
    <p>Changes apply to future scans across all cases in this workspace. Saved findings retain their original ruleset.</p>
    {loading && <p role="status">Loading rules…</p>}
    {notice && <p role="status">{notice}</p>}
    {error && <p role="alert">{error}</p>}
    {failure && !draft && <p role="alert">{failure}</p>}
    {inventory && <>
      {!data.yara_enabled && <p role="alert">YARA scanning is disabled by the server configuration.</p>}
      <p>{inventory.compiled_rules} enabled of {inventory.rules.length} · Ruleset <code>{inventory.ruleset_id.slice(0, 12)}</code></p>
      <div className="yara-list">
        {inventory.rules.map(rule => <article key={rule.source + ':' + rule.name}>
          <div>
            <strong>{rule.name}</strong>
            <p>{rule.meta.description}</p>
            <small>{rule.source}{rule.original && rule.original !== rule.text && ' · Modified'}</small>
          </div>
          {rule.text ? <div className="integration-controls">
            <button disabled={pending} onClick={() => edit(rule)}>Edit</button>
            <button role="switch" aria-checked={rule.enabled} aria-label={rule.name}
              disabled={pending} onClick={() => save({ ...rule, enabled: !rule.enabled })}>
              {rule.enabled ? 'Enabled' : 'Disabled'}
            </button>
          </div> : <small>Managed in source file</small>}
        </article>)}
      </div>
    </>}
    <dialog ref={dialog} aria-label="YARA rule editor" onCancel={event => {
      if (pending) event.preventDefault()
    }} onClose={() => { setDraft(null); setFailure('') }}>
      {draft && <form className="integration-form" onSubmit={event => { event.preventDefault(); save(draft) }}>
        <h2>{draft.name ? 'Edit rule' : 'Add rule'}</h2>
        <p>{draft.name ? 'Keep the existing rule identifier.' : 'Replace the example with one named YARA rule.'} Maximum 16 KiB.</p>
        <label>Rule source
          <textarea required spellCheck={false} rows={15} disabled={pending} value={draft.text}
            onChange={event => setDraft({ ...draft, text: event.target.value })} />
        </label>
        <div className="integration-controls">
          <input id="yara-enabled" type="checkbox" checked={draft.enabled} disabled={pending}
            onChange={event => setDraft({ ...draft, enabled: event.target.checked })} />
          <label htmlFor="yara-enabled">Enabled for new scans</label>
        </div>
        {failure && <p role="alert">{failure}</p>}
        <div className="integration-controls">
          {draft.original && <button type="button" disabled={pending}
            onClick={() => setDraft({ ...draft, text: draft.original, enabled: true })}>Restore default</button>}
          <button type="button" disabled={pending} onClick={() => dialog.current.close()}>Cancel</button>
          <button className="yara-primary" disabled={pending}>{pending ? 'Validating…' : 'Validate and save'}</button>
        </div>
      </form>}
    </dialog>
  </div>
}
