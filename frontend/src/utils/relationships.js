const SEVERITY_RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 }

// Obfuscated octets (e.g. 45.61.x.x) are kept, so a first-seen destination reads
// the same here as it does in the finding it came from.
const IP_RE = /\b(?:\d{1,3}|x)(?:\.(?:\d{1,3}|x)){3}(?::\d{1,5})?\b/g

function worseSeverity(a, b) {
  return (SEVERITY_RANK[a] ?? 9) <= (SEVERITY_RANK[b] ?? 9) ? a : b
}

// Each edge comes from a single stored record. Never infer a host from a case label.
export function relationshipEdges(records, matches = [], findings = []) {
  const edges = new Map()
  function connect(leftType, left, type, right, severity, id) {
    if (!left || right == null || right === '' || right === 'None') return
    const key = JSON.stringify([leftType, left, type, right])
    const edge = edges.get(key) ?? { key, leftType, left, type, right: String(right), ids: new Set() }
    edge.severity = worseSeverity(edge.severity, severity || 'INFO')
    edge.ids.add(id)
    edges.set(key, edge)
  }

  for (const [index, row] of records.entries()) {
    const host = row.Computer || row['Source IP'] || row['Src IP'] || row.SourceIp
    const target = row['Destination IP'] || row['Dst IP'] || row.DestinationIp
    const port = row['Destination Port'] ?? row['Dst Port'] ?? row.DestinationPort
    const source = row.source_file
    const link = (type, value) => connect(host ? 'Host' : 'Evidence', host || source, type, value,
      row.priority, row.artifact_id ?? index)
    if (host && source) link('Evidence', source)
    if (target) link('Destination', target)
    if (port != null && port !== '' && Number.isInteger(Number(port)) && port >= 0 && port <= 65535) {
      link('Port', 'Destination port ' + Number(port))
    }
    if (row.EventID != null) link('Event', [row.Provider, 'Event ' + row.EventID].filter(Boolean).join(' · '))
    link('Process', row.Image)
    link('Target process', row.TargetImage)
    link('File', row.FilePath || row.FileName)
    link('Registry', row.RegistryKey)
    link('Rule', row.matched_rules)
  }
  for (const [index, hit] of matches.entries()) {
    connect('YARA target', hit.target, 'YARA', hit.rule, 'INFO', index)
  }
  if (!records.length) {
    for (const item of deriveIndicators(findings)) {
      for (const host of item.hosts) {
        for (const id of item.findingIds) {
          if (findings.some(f => f.id === id && f.host === host)) {
            connect('Host', host, item.type, item.value, item.severity, id)
          }
        }
      }
    }
  }
  return [...edges.values()].sort((a, b) => Number(b.type === 'YARA') - Number(a.type === 'YARA') ||
    SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || b.ids.size - a.ids.size ||
    a.left.localeCompare(b.left) || a.right.localeCompare(b.right))
}

/**
 * Derives IOC-like indicators from the case findings. Nothing is invented: an
 * indicator only exists because a ranked finding refers to it, and it inherits
 * the worst severity among the findings that do.
 */
export function deriveIndicators(findings) {
  const map = new Map()

  const push = (type, value, finding) => {
    if (!value) return
    const key = `${type}::${value}`
    const existing = map.get(key)
    if (existing) {
      existing.severity = worseSeverity(existing.severity, finding.severity ?? 'INFO')
      if (finding.host) existing.hosts.add(finding.host)
      existing.findingIds.add(finding.id)
    } else {
      map.set(key, {
        id: key,
        type,
        value,
        severity: finding.severity ?? 'INFO',
        hosts: new Set(finding.host ? [finding.host] : []),
        findingIds: new Set(finding.id ? [finding.id] : []),
      })
    }
  }

  for (const finding of findings) {
    if (finding.technique?.id) {
      push('technique', `${finding.technique.id} · ${finding.technique.name}`, finding)
    }

    const haystack = `${finding.source ?? ''} ${finding.rationale ?? ''}`
    const matches = haystack.match(IP_RE)
    if (matches) {
      for (const m of new Set(matches)) push('network', m, finding)
    }

    if (finding.artifactType === 'file' && finding.source) push('file', finding.source, finding)
    if (finding.artifactType === 'registry' && finding.source) push('registry', finding.source, finding)
  }

  return [...map.values()].map((ind) => ({
    ...ind,
    hosts: [...ind.hosts],
    findingIds: [...ind.findingIds],
  }))
}
