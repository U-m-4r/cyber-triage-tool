export const bytesLabel = bytes => `${bytes} bytes (${(bytes / 1024 ** 2).toLocaleString()} MiB)`

export function uploadSizeError(file, kind, limits) {
  if (!file || !limits) return null
  if (file.size > limits.max_upload_bytes) return `File exceeds the HTTP upload maximum: ${bytesLabel(limits.max_upload_bytes)}.`
  const ext = file.name.split('.').pop().toLowerCase()
  if (kind === 'native' && ['evtx', 'dat', 'hiv', 'hive'].includes(ext) && file.size > limits.max_parse_bytes) {
    return `Native parser maximum: ${bytesLabel(limits.max_parse_bytes)}. No records will be parsed. Export a smaller time range to a new file and preserve the original evidence.`
  }
  return null
}
