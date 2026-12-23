import { appendFileSync, chmodSync, closeSync, existsSync, mkdirSync, openSync, readFileSync, readSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs'
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { ChainEntry, ChainPart, Config, JsonObject, ProwlarrIndexer, ProwlarrRelease, ReleaseCandidate, ScanScope, ScanState, ScanTrigger } from './types.js'

export const SEADEX = 'https://seadex.moe/api'
export const ANILIST = 'https://graphql.anilist.co'

const MODULE_DIR = dirname(fileURLToPath(import.meta.url))
const BASE_DIR = MODULE_DIR.endsWith(join('dist', 'server')) ? resolve(MODULE_DIR, '../..') : resolve(MODULE_DIR, '..')
export const DATA_DIR = process.env.DATA_DIR || BASE_DIR
export const STATIC_DIR = process.env.STATIC_DIR || join(BASE_DIR, 'static')
export const CONFIG_FILE = join(DATA_DIR, 'config.json')
export const ENCRYPTED_SECRETS_FILE = join(DATA_DIR, 'secrets.enc.json')
export const SECRETS_KEY_FILE = process.env.SECRETS_KEY_FILE || join(DATA_DIR, '.seadex-key')
export const CACHE_FILE = join(DATA_DIR, 'anilist_cache.json')
export const RESULTS_FILE = join(DATA_DIR, 'last_results.json')
export const SCAN_PROGRESS_FILE = join(DATA_DIR, 'scan_progress.json')
export const NOTIFIED_FILE = join(DATA_DIR, 'notified.json')
export const OWNED_TORRENTS_FILE = join(DATA_DIR, 'owned_torrents.json')
export const USER_RULES_FILE = join(DATA_DIR, 'user_rules.json')
export const HISTORY_FILE = join(DATA_DIR, 'scan_history.json')
export const LOG_DIR = join(DATA_DIR, 'logs')
export const LOG_FILE = join(LOG_DIR, 'app.log')

mkdirSync(LOG_DIR, { recursive: true })

export const DEFAULT_CONFIG: Config = {
  sonarr_url: '',
  sonarr_key: '',
  radarr_url: '',
  radarr_key: '',
  sonarr_category: 'sonarr-anime',
  radarr_category: 'radarr-anime',
  sonarr_unmonitor_best: true,
  qbittorrent_url: '',
  qbittorrent_user: '',
  qbittorrent_pass: '',
  webhook: '',
  notify_enabled: true,
  prowlarr_url: '',
  prowlarr_key: '',
  prowlarr_indexer_ids: [],
  diagnostics_api_key: '',
  scan_schedule: {
    enabled: true,
    mode: 'interval',
    interval_minutes: 1440,
    times: ['03:00'],
    weekdays: [0],
    timezone: 'UTC',
    missed_run: 'run_once',
  },
  hidden: [],
}

export const SECRET_CONFIG_KEYS = ['sonarr_key', 'radarr_key', 'qbittorrent_pass', 'webhook', 'prowlarr_key', 'diagnostics_api_key'] as const
export type SecretConfigKey = typeof SECRET_CONFIG_KEYS[number]

export function arrBaseUrl(value: unknown): string {
  return String(value || '').trim().replace(/\/+$/, '').replace(/\/api\/v\d+$/i, '').replace(/\/+$/, '')
}

export function arrApiUrl(value: unknown): string {
  const base = arrBaseUrl(value)
  return base ? `${base}/api/v3` : ''
}

export function prowlarrBaseUrl(config: Config): string {
  return String(config.prowlarr_url || '').trim().replace(/\/+$/, '')
}

interface EncryptedSecretsPayload {
  version: 1
  algorithm: 'aes-256-gcm'
  iv: string
  tag: string
  ciphertext: string
}

const SECRETS_AAD = Buffer.from('seadex-companion:secrets:v1', 'utf8')

export const scanState: ScanState = {
  running: false,
  progress: 0,
  total: 0,
  message: 'Idle',
  results: [],
  error: null,
  last_run: null,
  cancelled: false,
  trigger: null,
  source_errors: {},
}

export const autocheckState: { next: number | null; signature: string; pending: boolean } = {
  next: null,
  signature: '',
  pending: false,
}

export function setState(values: Partial<ScanState>): void {
  Object.assign(scanState, values)
}

export function getState(): ScanState {
  return { ...scanState, results: scanState.results }
}

function errorMessage(error: unknown): string {
  if (!(error instanceof Error)) return String(error)
  // Node's fetch reports every network failure as a bare "fetch failed" and
  // keeps the real reason (ECONNRESET, connect timeout, ...) on `cause`.
  const cause = (error as { cause?: { code?: string; message?: string } }).cause
  const detail = cause?.code || cause?.message
  return detail && !error.message.includes(detail) ? `${error.message} (${detail})` : error.message
}

function timestamp(date = new Date()): string {
  const pad = (value: number) => String(value).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`
}

function rotateLog(): void {
  try {
    if (!existsSync(LOG_FILE) || statSync(LOG_FILE).size < 5 * 1024 * 1024) return
    for (let index = 3; index >= 1; index -= 1) {
      const source = index === 1 ? LOG_FILE : `${LOG_FILE}.${index - 1}`
      const target = `${LOG_FILE}.${index}`
      if (existsSync(source)) renameSync(source, target)
    }
  } catch {
    // Logging must never stop the application.
  }
}

export function log(level: 'INFO' | 'WARNING' | 'ERROR', message: string): void {
  const line = `${timestamp()} [${level}] ${message}`
  rotateLog()
  try { appendFileSync(LOG_FILE, `${line}\n`, 'utf8') } catch { /* stdout is still available */ }
  if (level === 'ERROR') console.error(line)
  else if (level === 'WARNING') console.warn(line)
  else console.log(line)
}

/**
 * Reads only the tail of the log file (bounded by `limit` bytes) instead of the
 * whole file on every poll. Because the window is anchored to the end of the
 * current file, log rotation (which swaps in a fresh, smaller file) and external
 * truncation are handled automatically without any offset/inode bookkeeping.
 * A partial line at the head of the window is dropped so callers only ever see
 * complete lines.
 */
export function readLogTail(limit = 256 * 1024): string[] {
  try {
    if (!existsSync(LOG_FILE)) return []
    const size = statSync(LOG_FILE).size
    if (!size) return []
    const fd = openSync(LOG_FILE, 'r')
    try {
      const length = Math.min(limit, size)
      const buffer = Buffer.alloc(length)
      readSync(fd, buffer, 0, length, size - length)
      const text = buffer.toString('utf8')
      if (!text) return []
      const lines = text.split('\n')
      // A partial line can only appear at the head (we always stop at EOF).
      return lines.slice(1)
    } finally {
      closeSync(fd)
    }
  } catch {
    return []
  }
}

function readJson<T>(file: string, fallback: T, warning?: string): T {
  if (!existsSync(file)) return fallback
  try {
    return JSON.parse(readFileSync(file, 'utf8')) as T
  } catch (error) {
    if (warning) log('WARNING', `${warning} (${errorMessage(error)}), using defaults`)
    return fallback
  }
}

export function loadStringSet(file: string, warning: string, normalize: (value: unknown) => string | null = (value) => typeof value === 'string' && value ? value : null): Set<string> {
  const stored = readJson<unknown>(file, [], warning)
  if (!Array.isArray(stored)) {
    log('WARNING', `${warning} (expected a JSON array), using defaults`)
    return new Set()
  }
  return new Set(stored.map(normalize).filter((value): value is string => value !== null))
}

function writeJsonAtomic(file: string, value: unknown, pretty = false, mode?: number): void {
  mkdirSync(dirname(file), { recursive: true })
  const temporary = `${file}.tmp`
  writeFileSync(temporary, JSON.stringify(value, null, pretty ? 2 : undefined), { encoding: 'utf8', mode })
  if (mode !== undefined) chmodSync(temporary, mode)
  renameSync(temporary, file)
  if (mode !== undefined) chmodSync(file, mode)
}

function loadSecretKey(createIfMissing = false): Buffer {
  if (!existsSync(SECRETS_KEY_FILE)) {
    if (!createIfMissing) {
      throw new Error(`Encryption key file not found: ${SECRETS_KEY_FILE}. Restore the key used to encrypt the existing credentials.`)
    }
    mkdirSync(dirname(SECRETS_KEY_FILE), { recursive: true })
    try {
      writeFileSync(SECRETS_KEY_FILE, randomBytes(32), { flag: 'wx', mode: 0o600 })
      log('INFO', `Generated credential encryption key: ${SECRETS_KEY_FILE}`)
    } catch (error: any) {
      if (error?.code !== 'EEXIST') throw error
    }
  }
  const raw = readFileSync(SECRETS_KEY_FILE)
  const text = raw.toString('utf8').trim()
  if (/^[0-9a-f]{64}$/i.test(text)) return Buffer.from(text, 'hex')
  if (/^[A-Za-z0-9+/]+={0,2}$/.test(text)) {
    const decoded = Buffer.from(text, 'base64')
    if (decoded.length === 32) return decoded
  }
  if (raw.length === 32) return raw
  throw new Error(`Invalid encryption key in ${SECRETS_KEY_FILE}: expected 32 raw bytes, 64 hex characters, or base64 for 32 bytes`)
}

export function encryptSecretValues(secrets: Partial<Record<SecretConfigKey, string>>, key: Buffer): EncryptedSecretsPayload {
  if (key.length !== 32) throw new Error('AES-256-GCM requires a 32-byte encryption key')
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  cipher.setAAD(SECRETS_AAD)
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(secrets), 'utf8'), cipher.final()])
  return {
    version: 1,
    algorithm: 'aes-256-gcm',
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  }
}

export function decryptSecretValues(payload: EncryptedSecretsPayload, key: Buffer): Partial<Record<SecretConfigKey, string>> {
  if (payload.version !== 1 || payload.algorithm !== 'aes-256-gcm') throw new Error('Unsupported encrypted secrets format')
  if (key.length !== 32) throw new Error('AES-256-GCM requires a 32-byte encryption key')
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(payload.iv, 'base64'))
    decipher.setAAD(SECRETS_AAD)
    decipher.setAuthTag(Buffer.from(payload.tag, 'base64'))
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(payload.ciphertext, 'base64')),
      decipher.final(),
    ]).toString('utf8')
    const parsed = JSON.parse(plaintext) as JsonObject
    const secrets: Partial<Record<SecretConfigKey, string>> = {}
    for (const keyName of SECRET_CONFIG_KEYS) if (typeof parsed[keyName] === 'string') secrets[keyName] = parsed[keyName]
    return secrets
  } catch {
    throw new Error('Could not decrypt secrets: the key is incorrect or the encrypted file is damaged')
  }
}

function loadEncryptedSecrets(): Partial<Record<SecretConfigKey, string>> {
  if (!existsSync(ENCRYPTED_SECRETS_FILE)) return {}
  const payload = readJson<EncryptedSecretsPayload | null>(ENCRYPTED_SECRETS_FILE, null)
  if (!payload) throw new Error(`Could not read encrypted secrets file: ${ENCRYPTED_SECRETS_FILE}`)
  return decryptSecretValues(payload, loadSecretKey())
}

export function normalizeScanSchedule(value: unknown, legacyMinutes?: number): Config['scan_schedule'] {
  const source = value && typeof value === 'object' ? value as JsonObject : {}
  const mode = source.mode === 'daily' || source.mode === 'weekly' ? source.mode : 'interval'
  const requestedEnabled = source.enabled === undefined ? (legacyMinutes === undefined ? DEFAULT_CONFIG.scan_schedule.enabled : Number(legacyMinutes) > 0) : source.enabled === true
  const rawInterval = Number(source.interval_minutes ?? legacyMinutes ?? 1440)
  const intervalMinutes = !requestedEnabled && rawInterval === 0 ? DEFAULT_CONFIG.scan_schedule.interval_minutes : rawInterval
  if (requestedEnabled && mode === 'interval' && (!Number.isInteger(intervalMinutes) || intervalMinutes < 5 || intervalMinutes > 525_600)) throw new Error('scan_schedule.interval_minutes must be between 5 and 525600')
  const rawTimes = Array.isArray(source.times) ? source.times : ['03:00']
  const times = rawTimes.filter((time): time is string => typeof time === 'string' && /^(?:[01]\d|2[0-3]):[0-5]\d$/.test(time)).sort()
  if (requestedEnabled && mode !== 'interval' && times.length !== rawTimes.length) throw new Error('scan_schedule.times must contain valid HH:MM times')
  if (requestedEnabled && mode !== 'interval' && new Set(times).size !== times.length) throw new Error('scan_schedule.times must not contain duplicates')
  const rawWeekdays = Array.isArray(source.weekdays) ? source.weekdays : [0]
  const weekdays = rawWeekdays.map(Number).filter((day) => Number.isInteger(day) && day >= 0 && day <= 6).sort()
  if (requestedEnabled && mode === 'weekly' && (weekdays.length !== rawWeekdays.length || new Set(weekdays).size !== weekdays.length)) throw new Error('scan_schedule.weekdays must contain unique days from 0 to 6')
  const timezone = typeof source.timezone === 'string' && source.timezone ? source.timezone : 'UTC'
  try { new Intl.DateTimeFormat('en-US', { timeZone: timezone }).format() } catch { if (requestedEnabled && mode !== 'interval') throw new Error('scan_schedule.timezone must be a valid IANA timezone') }
  if (requestedEnabled && mode !== 'interval' && !times.length) throw new Error('scan_schedule.times must contain at least one HH:MM time')
  if (requestedEnabled && mode === 'weekly' && !weekdays.length) throw new Error('scan_schedule.weekdays must contain at least one day')
  return {
    enabled: requestedEnabled,
    mode, interval_minutes: intervalMinutes, times, weekdays, timezone,
    missed_run: source.missed_run === 'skip' ? 'skip' : 'run_once',
  }
}

export function loadConfig(): Config {
  const stored = readJson<Partial<Config> & { autocheck_minutes?: number; scan_webhook_secret?: string; webhook_debounce_seconds?: number }>(CONFIG_FILE, {}, 'Could not read config')
  const encryptedSecrets = loadEncryptedSecrets()
  const plaintextSecrets: Partial<Record<SecretConfigKey, string>> = {}
  let containsPlaintextSecretFields = false
  for (const key of SECRET_CONFIG_KEYS) {
    if (Object.prototype.hasOwnProperty.call(stored, key)) containsPlaintextSecretFields = true
    if (typeof stored[key] === 'string' && stored[key]) plaintextSecrets[key] = stored[key]
  }
  const legacyMinutes = Number(stored.autocheck_minutes)
  const scanSchedule = normalizeScanSchedule(stored.scan_schedule, legacyMinutes)
  const config = { ...DEFAULT_CONFIG, ...stored, scan_schedule: scanSchedule, ...encryptedSecrets, ...plaintextSecrets }
  delete config.autocheck_minutes
  delete config.scan_webhook_secret
  delete config.webhook_debounce_seconds
  config.sonarr_url = arrBaseUrl(config.sonarr_url)
  config.radarr_url = arrBaseUrl(config.radarr_url)
  const hasLegacySettings = ['autocheck_minutes', 'scan_webhook_secret', 'webhook_debounce_seconds'].some((key) => Object.prototype.hasOwnProperty.call(stored, key))
  if (containsPlaintextSecretFields || hasLegacySettings) {
    saveConfig(config)
    log('INFO', containsPlaintextSecretFields ? 'Migrated legacy configuration and plaintext secrets' : 'Migrated legacy configuration')
  }
  return config
}

export function publicConfig(config: Config): JsonObject {
  const result: JsonObject = { ...config }
  for (const key of SECRET_CONFIG_KEYS) {
    // The diagnostics key is only a read-only log/status token and this goes
    // to the logged-in admin UI only, so it stays visible and copyable.
    result[key] = key === 'diagnostics_api_key' ? String(config[key] || '') : ''
    result[`${key}_configured`] = Boolean(config[key])
  }
  return result
}

export function saveConfig(config: Config): void {
  const stored: JsonObject = { ...config }
  const secrets: Partial<Record<SecretConfigKey, string>> = {}
  for (const key of SECRET_CONFIG_KEYS) {
    if (config[key]) secrets[key] = config[key]
    delete stored[key]
  }
  if (Object.keys(secrets).length || existsSync(ENCRYPTED_SECRETS_FILE)) {
    const mayCreateKey = !existsSync(ENCRYPTED_SECRETS_FILE)
    writeJsonAtomic(ENCRYPTED_SECRETS_FILE, encryptSecretValues(secrets, loadSecretKey(mayCreateKey)), true, 0o600)
  }
  writeJsonAtomic(CONFIG_FILE, stored, true, 0o600)
}
export function loadCache(): JsonObject { return readJson<JsonObject>(CACHE_FILE, {}) }
export function saveCache(cache: JsonObject): void { writeJsonAtomic(CACHE_FILE, cache, true) }
export function saveLastResults(results: JsonObject[], lastRun: string | null): void {
  writeJsonAtomic(RESULTS_FILE, { results, last_run: lastRun })
}
export function loadLastResults(): JsonObject | null { return readJson<JsonObject | null>(RESULTS_FILE, null) }

export interface ScanProgress {
  trigger: ScanTrigger
  processedLibraryKeys: string[]
  totalItems: number
  startedAt: string
}

/**
 * Tracks which items an in-progress scan has already finished, separately
 * from the results checkpoint - lets an interrupted scan (container restart
 * mid-scan) be resumed via the "Continue scan" button without re-walking
 * items already done, instead of every scan always starting over from item
 * one. Cleared (null) once a scan actually finishes, is cancelled, or fails -
 * only a run cut short by the process dying outright should ever be resumable.
 */
export function saveScanProgress(progress: ScanProgress | null): void {
  if (progress === null) {
    try { unlinkSync(SCAN_PROGRESS_FILE) } catch { /* already gone */ }
    return
  }
  writeJsonAtomic(SCAN_PROGRESS_FILE, progress)
}
export function loadScanProgress(): ScanProgress | null { return readJson<ScanProgress | null>(SCAN_PROGRESS_FILE, null) }

export interface UserRules {
  mappings: Record<string, number>
  exclusions: string[]
}

const EMPTY_USER_RULES: UserRules = { mappings: {}, exclusions: [] }

export function loadUserRules(file = USER_RULES_FILE): UserRules {
  const stored = readJson<Partial<UserRules>>(file, EMPTY_USER_RULES, 'Could not read user rules')
  const mappings = stored.mappings && typeof stored.mappings === 'object' && !Array.isArray(stored.mappings)
    ? Object.fromEntries(Object.entries(stored.mappings).filter(([key, value]) => key && Number.isInteger(value) && Number(value) > 0).map(([key, value]) => [key, Number(value)]))
    : {}
  const exclusions = Array.isArray(stored.exclusions)
    ? [...new Set(stored.exclusions.filter((value): value is string => typeof value === 'string' && Boolean(value)))].sort()
    : []
  return { mappings, exclusions }
}

export function saveUserRules(rules: UserRules, file = USER_RULES_FILE): void {
  writeJsonAtomic(file, { mappings: rules.mappings, exclusions: [...new Set(rules.exclusions)].sort() }, true, 0o600)
}

export function libraryItemKey(item: JsonObject): string {
  return `${String(item.arr || 'Unknown')}:item${String(item.id ?? '')}`
}

export function exclusionRuleKey(libraryKey: string, season: number | null, part = ''): string {
  return `${libraryKey}:${season ?? 0}:${part || '*'}`
}

export function applyUserRulesToResults(results: JsonObject[], rules = loadUserRules()): JsonObject[] {
  const excluded = new Set(rules.exclusions)
  return results.map((result) => {
    const libraryKey = String(result.library_key || '')
    if (!libraryKey) return { ...result }
    const season = Number(result.season || 0)
    const seasonExcluded = excluded.has(exclusionRuleKey(libraryKey, season))
    const parts = [...new Set<string>((result.releases || []).map((release: JsonObject) => String(release.part || '')).filter(Boolean))]
    const excludedParts = parts.filter((part) => excluded.has(exclusionRuleKey(libraryKey, season, part)))
    return { ...result, excluded: seasonExcluded, excluded_parts: excludedParts }
  })
}

function resultIdentity(result: JsonObject): string {
  const base = String(result.library_key || `${result.arr || 'Unknown'}:${result.group_id ?? result.anilist_id ?? result.title ?? 'unknown'}`)
  return `${base}:${Number(result.season || 0)}`
}

function resultFallbackIdentity(result: JsonObject): string {
  return `${String(result.arr || 'Unknown')}:${titleKey(String(result.title || 'unknown'))}:${Number(result.season || 0)}`
}

function automationStatus(result: JsonObject): string {
  return result.status === 'partial' && result.upgrade_available ? 'upgrade' : String(result.status || 'unknown')
}

function previousResultIndex(previous: JsonObject[]): { byKey: Map<string, JsonObject>; byFallback: Map<string, JsonObject> } {
  return {
    byKey: new Map(previous.map((result) => [resultIdentity(result), result])),
    byFallback: new Map(previous.map((result) => [resultFallbackIdentity(result), result])),
  }
}

export function matchPreviousResult(previous: JsonObject[], current: JsonObject): JsonObject | null {
  const index = previousResultIndex(previous)
  return index.byKey.get(resultIdentity(current)) || index.byFallback.get(resultFallbackIdentity(current)) || null
}

function releaseGroupSet(result: JsonObject): Set<string> {
  return new Set(((result.releases || []) as JsonObject[]).map((release) => String(release.releaseGroup || '').trim().toLowerCase()).filter(Boolean))
}

function bestQualitySummary(result: JsonObject): string {
  const qualities = [...new Set(((result.releases || []) as JsonObject[])
    .filter((release) => release.kind === 'best')
    .map((release) => String(release.quality || '').trim())
    .filter(Boolean))]
  return qualities.join(' / ')
}

/** Human-readable specifics of what changed on releases.moe between two scans of the same title. */
export function describeResultChange(previous: JsonObject | null, current: JsonObject): string[] {
  if (!previous) return ['Newly added to your library']
  const details: string[] = []
  const from = automationStatus(previous)
  const hasReleases = Boolean((current.releases || []).length)
  if (from === 'missing' && hasReleases) details.push('Now listed on releases.moe')
  else if (from === 'uncovered' && hasReleases) details.push('Releases now available on SeaDex')
  const fromBest = String(previous.best_group || '').trim()
  const toBest = String(current.best_group || '').trim()
  if (toBest && toBest !== fromBest) details.push(fromBest ? `Best release changed: ${fromBest} → ${toBest}` : `New best release: ${toBest}`)
  const fromQuality = bestQualitySummary(previous)
  const toQuality = bestQualitySummary(current)
  if (fromQuality && toQuality && toQuality !== fromQuality) details.push(`Quality changed: ${fromQuality} → ${toQuality}`)
  const previousGroups = releaseGroupSet(previous)
  const newAlternatives: string[] = []
  for (const release of (current.releases || []) as JsonObject[]) {
    if (release.kind !== 'alt') continue
    const group = String(release.releaseGroup || '').trim()
    if (!group || previousGroups.has(group.toLowerCase()) || group.toLowerCase() === toBest.toLowerCase()) continue
    if (!newAlternatives.some((existing) => existing.toLowerCase() === group.toLowerCase())) newAlternatives.push(group)
  }
  if (newAlternatives.length) {
    details.push(`${newAlternatives.length === 1 ? 'New alternative' : `New alternatives (${newAlternatives.length})`}: ${newAlternatives.slice(0, 3).join(', ')}${newAlternatives.length > 3 ? '…' : ''}`)
  }
  const previousUnavailable = new Set(((previous.unavailable_parts || []) as JsonObject[]).map((part) => String(part.label || '').trim()).filter(Boolean))
  const currentUnavailable = new Set(((current.unavailable_parts || []) as JsonObject[]).map((part) => String(part.label || '').trim()).filter(Boolean))
  for (const label of previousUnavailable) if (!currentUnavailable.has(label)) details.push(`${label} now covered`)
  for (const label of currentUnavailable) if (!previousUnavailable.has(label)) details.push(`${label} no longer available on SeaDex`)
  if (String(previous.notes || '').trim() !== String(current.notes || '').trim()) details.push('releases.moe notes updated')
  return details.slice(0, 6)
}

export interface ScanHistoryChange extends JsonObject {
  type: 'new' | 'upgrade' | 'resolved' | 'changed' | 'removed'
  details: string[]
}

export interface ScanHistoryEntry extends JsonObject {
  id: string
  run_at: string
  trigger: ScanTrigger
  duration_seconds: number
  outcome: 'success' | 'partial' | 'cancelled' | 'failed'
  scanned_titles: number
  source_errors: Record<string, string>
  error?: string
  counts: Record<string, number>
  changes: ScanHistoryChange[]
}

export function buildScanHistoryEntry(previous: JsonObject[], current: JsonObject[], runAt: string, trigger: ScanTrigger = 'manual', metadata: { durationSeconds?: number; scannedTitles?: number; sourceErrors?: Record<string, string>; outcome?: ScanHistoryEntry['outcome']; error?: string } = {}): ScanHistoryEntry {
  const { byKey: before, byFallback: beforeByFallback } = previousResultIndex(previous)
  const after = new Map(current.map((result) => [resultIdentity(result), result]))
  const matchedBefore = new Set<string>()
  const counts = current.reduce<Record<string, number>>((summary, result) => {
    const status = automationStatus(result)
    summary[status] = (summary[status] || 0) + 1
    return summary
  }, {})
  const changes: ScanHistoryChange[] = []
  const describe = (result: JsonObject) => ({
    key: resultIdentity(result), title: String(result.title || 'Unknown title'), arr: String(result.arr || ''),
    season: Number(result.season || 0), best_group: result.best_group || null,
  })
  for (const [key, result] of after) {
    const old = before.get(key) || beforeByFallback.get(resultFallbackIdentity(result))
    const to = automationStatus(result)
    if (!old) changes.push({ type: 'new', ...describe(result), details: describeResultChange(null, result), from: null, to })
    else {
      matchedBefore.add(resultIdentity(old))
      const from = automationStatus(old)
      if (from !== 'upgrade' && to === 'upgrade') changes.push({ type: 'upgrade', ...describe(result), details: describeResultChange(old, result), from, to })
      else if (from === 'upgrade' && to !== 'upgrade') changes.push({ type: 'resolved', ...describe(result), details: [], from, to })
      else if (from !== to || String(old.best_group || '') !== String(result.best_group || '')) changes.push({ type: 'changed', ...describe(result), details: describeResultChange(old, result), from, to })
    }
  }
  for (const [key, result] of before) if (!after.has(key) && !matchedBefore.has(key)) changes.push({ type: 'removed', ...describe(result), details: [], from: automationStatus(result), to: null })
  const sourceErrors = metadata.sourceErrors || {}
  return { id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`, run_at: runAt, trigger, duration_seconds: metadata.durationSeconds || 0, outcome: metadata.outcome || (Object.keys(sourceErrors).length ? 'partial' : 'success'), scanned_titles: metadata.scannedTitles ?? current.length, source_errors: sourceErrors, ...(metadata.error ? { error: metadata.error } : {}), counts, changes: changes.slice(0, 250) }
}

export function loadScanHistory(file = HISTORY_FILE): ScanHistoryEntry[] {
  const stored = readJson<JsonObject>(file, { version: 1, scans: [] }, 'Could not read scan history')
  return stored && typeof stored === 'object' && Array.isArray(stored.scans) ? stored.scans.slice(0, 30) as ScanHistoryEntry[] : []
}

export function recordScanHistory(previous: JsonObject[], current: JsonObject[], runAt: string, file = HISTORY_FILE, trigger: ScanTrigger = 'manual', metadata: { durationSeconds?: number; scannedTitles?: number; sourceErrors?: Record<string, string>; outcome?: ScanHistoryEntry['outcome']; error?: string } = {}): ScanHistoryEntry {
  const entry = buildScanHistoryEntry(previous, current, runAt, trigger, metadata)
  writeJsonAtomic(file, { version: 1, scans: [entry, ...loadScanHistory(file)].slice(0, 30) }, true)
  return entry
}

export interface ScannedDataInfo {
  cache_entries: number
  results: number
  last_run: string | null
  cache_valid: boolean
  results_valid: boolean
}

export function scannedDataInfo(cacheFile = CACHE_FILE, resultsFile = RESULTS_FILE): ScannedDataInfo {
  let cache: JsonObject = {}
  let saved: JsonObject | null = null
  const cacheExists = existsSync(cacheFile)
  const resultsExists = existsSync(resultsFile)
  let cacheValid = true
  let resultsValid = true
  try { if (cacheExists) cache = JSON.parse(readFileSync(cacheFile, 'utf8')) as JsonObject } catch { cacheValid = false }
  try { if (resultsExists) saved = JSON.parse(readFileSync(resultsFile, 'utf8')) as JsonObject } catch { resultsValid = false }
  const cacheShapeValid = !cacheExists || (cache !== null && typeof cache === 'object' && !Array.isArray(cache))
  const resultsShapeValid = !resultsExists || (saved !== null && typeof saved === 'object' && Array.isArray(saved.results) && (saved.last_run == null || typeof saved.last_run === 'string'))
  return {
    cache_entries: cache && typeof cache === 'object' && !Array.isArray(cache) ? Object.keys(cache).length : 0,
    results: Array.isArray(saved?.results) ? saved.results.length : 0,
    last_run: typeof saved?.last_run === 'string' ? saved.last_run : null,
    cache_valid: cacheValid && cacheShapeValid,
    results_valid: resultsValid && resultsShapeValid,
  }
}

export function clearScannedData(cacheFile = CACHE_FILE, resultsFile = RESULTS_FILE): { cacheEntries: number; results: number } {
  const info = scannedDataInfo(cacheFile, resultsFile)
  writeJsonAtomic(cacheFile, {}, true)
  writeJsonAtomic(resultsFile, { results: [], last_run: null }, true)
  setState({ progress: 0, total: 0, message: 'Idle', results: [], error: null, last_run: null })
  return { cacheEntries: info.cache_entries, results: info.results }
}
export function loadNotified(file = NOTIFIED_FILE): Set<string> { return loadStringSet(file, 'Could not read notification history') }
export function saveNotified(keys: Set<string>, file = NOTIFIED_FILE): void { writeJsonAtomic(file, [...keys].sort()) }

let activeScanController: AbortController | null = null

async function fetchWithTimeout(url: string, init: RequestInit = {}, timeout = 60_000): Promise<Response> {
  const timeoutSignal = AbortSignal.timeout(timeout)
  const signal = activeScanController ? AbortSignal.any([activeScanController.signal, timeoutSignal]) : timeoutSignal
  return fetch(url, { ...init, redirect: 'manual', signal })
}

export function cancelScan(): boolean {
  if (!activeScanController || activeScanController.signal.aborted) return false
  activeScanController.abort()
  return true
}

export async function api(url: string, key?: string, init: RequestInit = {}): Promise<any> {
  try {
    const headers = new Headers(init.headers)
    if (key) headers.set('X-Api-Key', key)
    const response = await fetchWithTimeout(url, { ...init, headers })
    if (!response.ok) {
      log('ERROR', `API ${url} → HTTP ${response.status}`)
      throw new Error(`HTTP ${response.status}`)
    }
    return await response.json()
  } catch (error) {
    log('ERROR', `API request to ${url} failed: ${errorMessage(error)}`)
    throw error
  }
}

export function guessQuality(filename: string): string {
  const resolution = filename.match(/(2160p|1080p|720p)/i)?.[1] || '?'
  const source = filename.match(/(Blu-ray|Web-DL|WebRip|BD-Remux)/i)?.[1] || ''
  return `${resolution} ${source}`.trim()
}

export function seasonsFromFiles(files: JsonObject[] = []): Set<number> {
  const seasons = new Set<number>()
  for (const file of files) {
    for (const match of String(file.name || '').matchAll(/S(\d{1,3})E(\d{1,3})/gi)) seasons.add(Number(match[1]))
  }
  return seasons
}

/** Integer episode numbers parsed from a candidate's source files; extras without parseable numbers are ignored. */
function candidateEpisodes(candidate: ReleaseCandidate): number[] {
  const episodes: number[] = []
  for (const file of candidate.source_files || []) {
    const parsed = episodeFromFilename(file.name)
    if (parsed && Number.isInteger(parsed.episode)) episodes.push(parsed.episode)
  }
  return episodes.sort((left, right) => left - right)
}

/**
 * Groups upload a season either as one batched torrent or as multiple
 * complementary torrents (per-episode uploads or partial batches). Complementary
 * uploads from the same group and tracker — ones whose episode coverage does not
 * overlap — are merged into a single candidate so downloading the group queues
 * the entire season. Overlapping uploads (re-releases of the same episodes under
 * new hashes) stay separate so pickBest can choose one torrent.
 */
export function mergeComplementaryCandidates(candidates: ReleaseCandidate[]): ReleaseCandidate[] {
  const sets = new Map<string, Array<{ members: ReleaseCandidate[]; coverage: Set<number> }>>()
  for (const candidate of candidates) {
    const key = `${candidate.releaseGroup.trim().toLowerCase()}\0${String(candidate.tracker || '').trim().toLowerCase()}`
    const episodes = candidateEpisodes(candidate)
    const groupSets = sets.get(key) || []
    // A candidate with no parseable per-episode filenames (a full-season BD
    // remux named by volume/disc, say) can't prove it doesn't overlap an
    // existing set - `!episodes.some(...)` on an empty array is vacuously
    // true, which used to let it merge into ANY set regardless of what that
    // set actually covers, silently combining two unrelated releases (e.g. a
    // "Best" and an "Alt" from the same group) into one. Treat "unknown
    // coverage" as "assume it overlaps" instead, so it always starts its own
    // set and stays a separate, selectable release.
    let target = episodes.length ? groupSets.find((set) => !episodes.some((episode) => set.coverage.has(episode))) : undefined
    if (!target) { target = { members: [], coverage: new Set<number>() }; groupSets.push(target); sets.set(key, groupSets) }
    target.members.push(candidate)
    for (const episode of episodes) target.coverage.add(episode)
  }
  const merged: ReleaseCandidate[] = []
  for (const groupSets of sets.values()) {
    for (const set of groupSets) {
      if (set.members.length === 1) { merged.push(set.members[0]); continue }
      const members = [...set.members].sort((left, right) =>
        (candidateEpisodes(left)[0] ?? Number.POSITIVE_INFINITY) - (candidateEpisodes(right)[0] ?? Number.POSITIVE_INFINITY))
      merged.push({
        ...members[0],
        size: members.reduce((sum, member) => sum + (member.size || 0), 0),
        file_count: members.reduce((sum, member) => sum + (member.file_count || 0), 0),
        info_hashes: members.flatMap((member) => member.info_hashes),
        source_files: members.flatMap((member) => member.source_files || []),
        is_best: members.some((member) => member.is_best),
      })
    }
  }
  return merged
}

export async function seadexBest(): Promise<Map<number, JsonObject>> {
  const best = new Map<number, JsonObject>()
  let page = 1
  while (true) {
    const data = await api(`${SEADEX}/collections/entries/records?page=${page}&perPage=500&expand=trs`)
    for (const item of data.items as JsonObject[]) {
      const alid = Number(item.alID)
      const torrents = item.expand?.trs || []
      if (!best.has(alid)) best.set(alid, { url: `https://releases.moe/${alid}/`, notes: item.notes || '-', seasons: {} })
      const entry = best.get(alid)!
      // Keep filler/placeholder pages even when SeaDex has no torrents. The
      // scanner can then mark the mapped season as uncovered (with its page
      // link) instead of incorrectly claiming that it is not listed at all.
      if (!torrents.length) continue
      const torrentInfos: Array<[JsonObject, JsonObject[], Set<number>]> = []
      const entrySeasons = new Set<number>()
      for (const torrent of torrents) {
        const files = torrent.files || []
        const seasons = seasonsFromFiles(files)
        for (const season of seasons) entrySeasons.add(season)
        torrentInfos.push([torrent, files, seasons])
      }
      for (const [torrent, files, detectedSeasons] of torrentInfos) {
        const seasons = detectedSeasons.size ? detectedSeasons : (entrySeasons.size ? entrySeasons : new Set([0]))
        const quality = guessQuality(files.map((file) => file.name || '').join(' '))
        const sizes = new Map<number, number>()
        const counts = new Map<number, number>()
        for (const file of files) {
          const season = Number(String(file.name || '').match(/S(\d{1,3})E/i)?.[1] || 0)
          sizes.set(season, (sizes.get(season) || 0) + (file.length || 0))
          counts.set(season, (counts.get(season) || 0) + 1)
        }
        for (const season of seasons) {
          entry.seasons[season] ||= { candidates: [] }
          let size = sizes.get(season) || 0
          let count = counts.get(season) || 0
          if (!size && season !== 0) size = sizes.get(0) || 0
          if (!count && season !== 0) count = counts.get(0) || 0
          const seasonFiles = detectedSeasons.size > 1
            ? files.filter((file) => Number(String(file.name || '').match(/S(\d{1,3})E/i)?.[1] || 0) === season)
            : files
          const hash = String(torrent.infoHash || '')
          const release: ReleaseCandidate = {
            releaseGroup: torrent.releaseGroup,
            tracker: torrent.tracker,
            quality,
            tags: torrent.tags || [],
            dual_audio: Boolean(torrent.dualAudio),
            size,
            file_count: count,
            info_hashes: hash ? [hash] : [],
            is_best: Boolean(torrent.isBest),
            source_files: seasonFiles.map((file) => ({ name: String(file.name || ''), length: Number(file.length || 0) })),
          }
          ;(entry.seasons[season].candidates as ReleaseCandidate[]).push(release)
        }
      }
    }
    if (page >= data.totalPages) break
    page += 1
  }
  for (const entry of best.values()) {
    for (const slot of Object.values(entry.seasons || {})) {
      const candidates = (slot as JsonObject).candidates
      if (Array.isArray(candidates) && candidates.length > 1) (slot as JsonObject).candidates = mergeComplementaryCandidates(candidates as ReleaseCandidate[])
    }
  }
  return best
}

export async function localItems(config: Config, scope: ScanScope = {}): Promise<JsonObject[]> {
  const items: JsonObject[] = []
  const now = Date.now()
  if (config.sonarr_url && config.sonarr_key) {
    const series = await api(`${arrApiUrl(config.sonarr_url)}/series`, config.sonarr_key) as JsonObject[]
    for (const show of series) {
      if (scope.sonarrIds?.length && !scope.sonarrIds.includes(Number(show.id))) continue
      const [episodes, episodeFiles] = await Promise.all([
        api(`${arrApiUrl(config.sonarr_url)}/episode?seriesId=${show.id}`, config.sonarr_key),
        api(`${arrApiUrl(config.sonarr_url)}/episodefile?seriesId=${show.id}`, config.sonarr_key),
      ]) as [JsonObject[], JsonObject[]]
      const fileGroups = new Map<number, string>()
      const fileSizes = new Map<number, number>()
      for (const file of episodeFiles) {
        const group = String(file.releaseGroup || '').trim()
        if (file.id && group) fileGroups.set(Number(file.id), group)
        if (file.id) fileSizes.set(Number(file.id), Number(file.size || 0))
      }
      const groupsBySeasonEpisode = new Map<number, Map<string, Set<number>>>()
      const episodeNumbersBySeason = new Map<number, Set<number>>()
      const fileEpisodes = new Map<number, { season: number; episode: number }[]>()
      const fileSizesBySeasonEpisode = new Map<number, Map<number, number[]>>()
      // A season is shown when any episode has aired or any episode file exists;
      // announced seasons with neither signal (TVDB usually leaves air dates
      // empty until a schedule is set) are assumed unreleased and hidden.
      const seasonAired = new Map<number, boolean>()
      const seasonHasFile = new Set<number>()
      for (const episode of episodes) {
        const season = Number(episode.seasonNumber || 0)
        if (Number.isInteger(season) && season > 0) {
          const airDate = Date.parse(String(episode.airDate || ''))
          if (Number.isFinite(airDate)) seasonAired.set(season, (seasonAired.get(season) ?? false) || airDate <= now)
        }
        const number = Number(episode.episodeNumber || 0)
        if (!Number.isInteger(season) || season <= 0 || !Number.isInteger(number) || number <= 0) continue
        const seasonNumbers = episodeNumbersBySeason.get(season) || new Set<number>()
        seasonNumbers.add(number); episodeNumbersBySeason.set(season, seasonNumbers)
        const fileId = Number(episode.episodeFileId || episode.episodeFile?.id || 0)
        if (fileId > 0) seasonHasFile.add(season)
        const group = String(episode.episodeFile?.releaseGroup || fileGroups.get(fileId) || '').trim()
        if (fileId && !fileSizes.has(fileId) && episode.episodeFile?.size) fileSizes.set(fileId, Number(episode.episodeFile.size))
        if (fileId) fileEpisodes.set(fileId, [...(fileEpisodes.get(fileId) || []), { season, episode: number }])
        const exactSize = fileId ? fileSizes.get(fileId) || 0 : 0
        if (exactSize > 0) {
          const bySeason = fileSizesBySeasonEpisode.get(season) || new Map<number, number[]>()
          bySeason.set(number, [...(bySeason.get(number) || []), exactSize]); fileSizesBySeasonEpisode.set(season, bySeason)
        }
        if (!group) continue
        const groups = groupsBySeasonEpisode.get(season) || new Map<string, Set<number>>()
        const numbers = groups.get(group) || new Set<number>()
        numbers.add(number); groups.set(group, numbers); groupsBySeasonEpisode.set(season, groups)
      }
      const sizesBySeasonEpisode = new Map<number, Map<number, number>>()
      for (const [fileId, linkedEpisodes] of fileEpisodes) {
        const size = fileSizes.get(fileId) || 0
        if (!size || !linkedEpisodes.length) continue
        const share = size / linkedEpisodes.length
        for (const linked of linkedEpisodes) {
          const sizes = sizesBySeasonEpisode.get(linked.season) || new Map<number, number>()
          sizes.set(linked.episode, (sizes.get(linked.episode) || 0) + share)
          sizesBySeasonEpisode.set(linked.season, sizes)
        }
      }
      const seasons: JsonObject = {}
      for (const season of show.seasons || []) {
        const number = season.seasonNumber || 0
        if (number === 0) continue
        if (seasonAired.get(Number(number)) !== true && !seasonHasFile.has(Number(number))) continue
        const stats = season.statistics || {}
        const groups = stats.releaseGroups || []
        const episodeGroups = groupsBySeasonEpisode.get(Number(number))
        const episodeSizes = sizesBySeasonEpisode.get(Number(number))
        const episodeNumbers = [...(episodeNumbersBySeason.get(Number(number)) || [])].sort((left, right) => left - right)
        seasons[number] = {
          groups,
          size: stats.sizeOnDisk || 0,
          episode_numbers: episodeNumbers,
          episode_count: episodeNumbers.length || Number(stats.episodeCount || stats.totalEpisodeCount || 0) || null,
          groups_by_episode: episodeGroups
            ? Object.fromEntries([...episodeGroups].map(([group, numbers]) => [group, [...numbers].sort((left, right) => left - right)]))
            : {},
          sizes_by_episode: episodeSizes ? Object.fromEntries(episodeSizes) : {},
          file_sizes_by_episode: fileSizesBySeasonEpisode.has(Number(number)) ? Object.fromEntries(fileSizesBySeasonEpisode.get(Number(number))!) : {},
        }
      }
      if (Object.keys(seasons).length) items.push({ arr: 'Sonarr', id: show.id, title: show.title, slug: show.titleSlug, tvdb_id: show.tvdbId || null, seasons })
    }
  }
  if (config.radarr_url && config.radarr_key) {
    const movies = await api(`${arrApiUrl(config.radarr_url)}/movie`, config.radarr_key) as JsonObject[]
    for (const movie of movies) {
      if (scope.radarrIds?.length && !scope.radarrIds.includes(Number(movie.id))) continue
      const stats = movie.statistics || {}
      // A movie is shown once it has reached its cinema release date or any
      // file exists; entries with neither signal are assumed unreleased.
      const inCinemas = Date.parse(String(movie.inCinemas || ''))
      if (!(Number.isFinite(inCinemas) && inCinemas <= now) && Number(stats.sizeOnDisk || 0) <= 0) continue
      const groups = stats.releaseGroups || []
      items.push({
        arr: 'Radarr', id: movie.id, title: movie.title, slug: movie.titleSlug, tmdb_id: movie.tmdbId || null,
        seasons: { 0: { groups, size: stats.sizeOnDisk || 0 } },
      })
    }
  }
  return items
}

export function arrItemUrl(config: Config | JsonObject, item: JsonObject): string | null {
  const base = arrBaseUrl(config[`${String(item.arr).toLowerCase()}_url`])
  if (!base) return null
  const path = item.arr === 'Sonarr' ? 'series' : 'movie'
  return `${base}/${path}/${item.slug || item.id}`
}

export const APP_VERSION = (() => {
  try { return String(JSON.parse(readFileSync(join(BASE_DIR, 'package.json'), 'utf8')).version || '0.0.0') }
  catch { return '0.0.0' }
})()

const GITHUB_RELEASES_URL = 'https://api.github.com/repos/hiranaka99/SeaDex-Companion/releases/latest'
const UPDATE_CHECK_TTL = 60 * 60 * 1000
const UPDATE_CHECK_RETRY_TTL = 5 * 60 * 1000

export interface UpdateInfo {
  current: string
  latest: string | null
  url: string | null
}

export function compareVersions(left: string, right: string): number {
  const a = left.split('.').map((part) => Number.parseInt(part, 10) || 0)
  const b = right.split('.').map((part) => Number.parseInt(part, 10) || 0)
  for (let index = 0; index < Math.max(a.length, b.length); index += 1) {
    const diff = (a[index] ?? 0) - (b[index] ?? 0)
    if (diff !== 0) return diff
  }
  return 0
}

let updateCheck: { result: UpdateInfo; at: number; ttl: number } | null = null
let updateCheckInFlight: Promise<UpdateInfo> | null = null

export function resetUpdateCheck(): void {
  updateCheck = null
  updateCheckInFlight = null
}

/**
 * Checks the GitHub releases API for a newer version. Results are cached for an
 * hour (five minutes after a failure) so the endpoint stays cheap under UI
 * polling; a GitHub outage never surfaces as an error, it just reports no update.
 */
export async function checkForUpdates(): Promise<UpdateInfo> {
  const now = Date.now()
  if (updateCheck && now - updateCheck.at < updateCheck.ttl) return updateCheck.result
  if (!updateCheckInFlight) {
    updateCheckInFlight = (async () => {
      let result: UpdateInfo = { current: APP_VERSION, latest: null, url: null }
      let ok = false
      try {
        const release = await api(GITHUB_RELEASES_URL)
        ok = true
        const tag = String(release?.tag_name || '').replace(/^v/, '')
        if (tag && compareVersions(tag, APP_VERSION) > 0) {
          result = { current: APP_VERSION, latest: tag, url: String(release.html_url || 'https://github.com/hiranaka99/SeaDex-Companion/releases') }
        }
      } catch { /* GitHub unreachable or rate limited; keep reporting up to date. */ }
      updateCheck = { result, at: Date.now(), ttl: ok ? UPDATE_CHECK_TTL : UPDATE_CHECK_RETRY_TTL }
      return result
    })().finally(() => { updateCheckInFlight = null })
  }
  return updateCheckInFlight
}

let lastAnilist = 0
const sleep = (milliseconds: number) => new Promise((done) => setTimeout(done, milliseconds))

async function pacedAniList(payload: JsonObject, search: boolean): Promise<any> {
  let lastError = 'unknown error'
  for (let attempt = 0; attempt < 6; attempt += 1) {
    const wait = 2050 - (Date.now() - lastAnilist)
    if (wait > 0) await sleep(wait)
    lastAnilist = Date.now()
    let response: Response
    try {
      response = await fetchWithTimeout(ANILIST, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
      }, 30_000)
    } catch (error) {
      lastError = errorMessage(error)
      log('WARNING', `AniList ${search ? 'search ' : ''}network error, retrying: ${lastError}`)
      await sleep(3000)
      continue
    }
    if (response.status === 429) {
      log('WARNING', `AniList ${search ? 'search ' : ''}rate limit (HTTP 429), backing off`)
      await sleep((Number(response.headers.get('Retry-After') || 60) + 1) * 1000)
      continue
    }
    if (!response.ok) {
      const detail = (await response.text()).slice(0, 160)
      lastError = `HTTP ${response.status}${detail ? `: ${detail}` : ''}`
      log('WARNING', `AniList ${search ? 'search ' : ''}request failed (${lastError}), retrying`)
      await sleep(3000)
      continue
    }
    let body: any = null
    try { body = await response.json() } catch (error) {
      lastError = `invalid JSON: ${errorMessage(error)}`
      log('WARNING', `AniList ${search ? 'search ' : ''}response was invalid, retrying: ${lastError}`)
      await sleep(3000)
      continue
    }
    if (Array.isArray(body?.errors) && body.errors.length) {
      lastError = body.errors.map((error: JsonObject) => error.message || 'GraphQL error').join('; ')
      log('WARNING', `AniList ${search ? 'search ' : ''}GraphQL error, retrying: ${lastError}`)
      await sleep(3000)
      continue
    }
    return search ? (body?.data?.Page?.media || []) : (body?.data?.Media || {})
  }
  throw new Error(`AniList ${search ? 'search ' : ''}request failed after 6 attempts: ${lastError}`)
}

export async function alMedia(query: string, variables: JsonObject): Promise<JsonObject> {
  return pacedAniList({ query, variables }, false)
}
export async function alSearch(query: string, variables: JsonObject): Promise<JsonObject[]> {
  return pacedAniList({ query, variables }, true)
}

export async function searchAniListTitles(title: string): Promise<JsonObject[]> {
  const query = 'query($t:String){Page(perPage:12){media(search:$t,type:ANIME,sort:SEARCH_MATCH){id format seasonYear episodes title{romaji english native} coverImage{large extraLarge}}}}'
  const matches = await alSearch(query, { t: title.trim() })
  return matches.map((media) => {
    const titles = media.title || {}; const cover = media.coverImage || {}
    return {
      id: Number(media.id), title: titles.english || titles.romaji || titles.native || `AniList #${media.id}`,
      romaji: titles.romaji || null, year: media.seasonYear || null, format: media.format || null,
      episodes: media.episodes ?? null, cover: cover.extraLarge || cover.large || null,
    }
  })
}

export function normalizeTitle(title: string): string {
  if (!title) return ''
  return title.replace(/×/g, 'x').replace(/[‘’]/g, "'").replace(/[–—]/g, '-').replace(/…/g, '...')
    .replace(/[«»]/g, '').replace(/\s*[:-]\s*(The\s+Movie|Movie|Theatrical)\b.*$/i, '')
    .replace(/\s+/g, ' ').trim()
}

export function searchCandidates(title: string): string[] {
  const normalized = normalizeTitle(title)
  const spaced = normalized.replace(/([a-z])\s*([Xx])\s*([A-Z])/g, '$1 $2 $3')
  const seen = new Set<string>()
  return [title, normalized, spaced].filter((candidate) => {
    const key = candidate?.toLowerCase()
    if (!key || seen.has(key)) return false
    seen.add(key)
    return true
  })
}

export function titleKey(title?: string | null): string {
  return (title || '').toLowerCase().replace(/’/g, "'").replace(/[^a-z0-9]+/g, '')
}

export function pickAniListSearchResult(candidates: JsonObject[], title: string): JsonObject | null {
  const wanted = titleKey(title)
  const score = (media: JsonObject): number[] => {
    const titles = media.title || {}
    const exact = Boolean(wanted && ['english', 'romaji', 'native'].some((key) => titleKey(titles[key]) === wanted))
    const seasonFormat = ['TV', 'TV_SHORT', 'ONA'].includes(media.format)
    return [exact ? 3 : 0, seasonFormat ? 1 : 0, -(media.seasonYear || 9999), -(media.id || 0)]
  }
  const compare = (left: number[], right: number[]) => {
    for (let i = 0; i < left.length; i += 1) if (left[i] !== right[i]) return left[i] - right[i]
    return 0
  }
  return candidates.reduce<JsonObject | null>((best, candidate) => !best || compare(score(candidate), score(best)) > 0 ? candidate : best, null)
}

export async function anilistLookup(title: string, cache: JsonObject, search = alSearch, persist = saveCache): Promise<JsonObject | null> {
  const cacheKey = `lookup:v2:${title}`
  if (cache[cacheKey]) return cache[cacheKey]
  const query = 'query($t:String){Page(perPage:10){media(search:$t,type:ANIME,sort:SEARCH_MATCH){id format season seasonYear episodes title{romaji english native} coverImage{large extraLarge} bannerImage}}}'
  for (const candidate of searchCandidates(title)) {
    const data = pickAniListSearchResult(await search(query, { t: candidate }), candidate)
    if (data) {
      const cover = data.coverImage || {}
      const entry = { id: data.id, cover: cover.extraLarge || cover.large, banner: data.bannerImage }
      cache[cacheKey] = entry
      persist(cache)
      return entry
    }
  }
  return null
}

const SEASON_FORMATS = new Set(['TV', 'TV_SHORT', 'ONA'])
const SEASON_ORDER: JsonObject = { WINTER: 0, SPRING: 1, SUMMER: 2, FALL: 3 }
const COUR_PART_RE = /\b(?:part|cour)\s*(?:[-:]\s*)?(\d+|first|second|third|fourth|1st|2nd|3rd|4th)\b/i
const COUR_ORDINALS: JsonObject = { first: 1, '1st': 1, second: 2, '2nd': 2, third: 3, '3rd': 3, fourth: 4, '4th': 4 }

export function courPartNumber(media: JsonObject): number | null {
  const titles = media.title || {}
  for (const title of [titles.english, titles.romaji, titles.native]) {
    const value = String(title || '').match(COUR_PART_RE)?.[1]?.toLowerCase()
    if (value) return /^\d+$/.test(value) ? Number(value) : COUR_ORDINALS[value]
  }
  return null
}

function mediaPart(id: number, data: JsonObject, fallback: JsonObject = {}): ChainPart & JsonObject {
  const cover = data.coverImage || {}
  const titles = data.title || {}
  return {
    id, cover: cover.extraLarge || cover.large || fallback.cover,
    banner: data.bannerImage || fallback.banner,
    episodeCount: data.episodes ?? null,
    title: titles.english || titles.romaji,
  }
}

export interface AniListDependencies {
  lookup?: typeof anilistLookup
  media?: typeof alMedia
  persist?: typeof saveCache
}

export async function anilistChain(title: string, cache: JsonObject, dependencies: AniListDependencies = {}, overrideId?: number): Promise<ChainEntry[]> {
  const lookup = dependencies.lookup || anilistLookup
  const media = dependencies.media || alMedia
  const persist = dependencies.persist || saveCache
  const base = overrideId ? { id: overrideId } : await lookup(title, cache)
  if (!base) return []
  const chainKey = `chain:v8:${base.id}`
  if (cache[chainKey]) return cache[chainKey].chain || []
  const query = 'query($id:Int){Media(id:$id,type:ANIME){id format season seasonYear episodes title{romaji english native} coverImage{large extraLarge} bannerImage relations{edges{relationType node{id}}}}}'
  const nodes = new Map<number, JsonObject>()
  const seen = new Set<number>([base.id])
  const queue = [base.id as number]
  while (queue.length && nodes.size < 50) {
    const id = queue.shift()!
    const data = await media(query, { id })
    if (!Object.keys(data).length) continue
    nodes.set(id, data)
    for (const edge of data.relations?.edges || []) {
      const nextId = edge.node?.id
      if (edge.relationType === 'SEQUEL' && nextId && !seen.has(nextId)) {
        seen.add(nextId)
        queue.push(nextId)
      }
    }
  }
  const discovery = new Map([...nodes.keys()].map((id, index) => [id, index]))
  const seasonIds = [...nodes.keys()].filter((id) => id !== base.id && SEASON_FORMATS.has(nodes.get(id)?.format))
  seasonIds.sort((left, right) => {
    const a = nodes.get(left) || {}; const b = nodes.get(right) || {}
    const aa = [discovery.get(left) || 0, a.seasonYear || 0, SEASON_ORDER[a.season] ?? 4, left]
    const bb = [discovery.get(right) || 0, b.seasonYear || 0, SEASON_ORDER[b.season] ?? 4, right]
    for (let index = 0; index < aa.length; index += 1) if (aa[index] !== bb[index]) return aa[index] - bb[index]
    return 0
  })
  const groups: number[][] = [[base.id]]
  const groupById = new Map<number, number[]>([[base.id, groups[0]]])
  for (const id of seasonIds) {
    const data = nodes.get(id)!
    let group: number[] | undefined
    if ((courPartNumber(data) || 0) >= 2) {
      const prequels = (data.relations?.edges || []).filter((edge: JsonObject) => edge.relationType === 'PREQUEL').map((edge: JsonObject) => edge.node?.id)
      group = prequels.map((prequel: number) => groupById.get(prequel)).find(Boolean) || groups.at(-1)
    }
    if (!group) { group = []; groups.push(group) }
    group.push(id); groupById.set(id, group)
  }
  const chain = groups.map((ids, index) => {
    const parts = ids.map((id) => mediaPart(id, nodes.get(id) || {}, id === base.id ? base : {}))
    const first = parts[0]
    const counts = parts.map((part) => part.episodeCount)
    return {
      season: index + 1, id: first.id, ids: parts.map((part) => part.id), parts,
      cover: first.cover, banner: first.banner,
      episodeCount: counts.every((count) => count !== null) ? counts.reduce((sum, count) => sum + count, 0) : null,
    } as unknown as ChainEntry
  })
  cache[chainKey] = { chain }
  persist(cache)
  return chain
}

export function isDownloadable(release: JsonObject): boolean {
  return (release.info_hashes || []).some((hash: string) => /^[0-9a-f]{40}$/i.test(hash))
}

export function pickBest(candidates: ReleaseCandidate[], episodeCount?: number | null): [ReleaseCandidate | null, ReleaseCandidate[]] {
  if (!candidates.length) return [null, []]
  const flagged = candidates.filter((candidate) => candidate.is_best)
  let pool = flagged.length ? flagged : [...candidates]
  if (episodeCount && episodeCount > 0) {
    const matching = pool.filter((candidate) => candidate.file_count === episodeCount)
    if (matching.length) pool = matching
  }
  const downloadable = pool.filter(isDownloadable)
  const selectedPool = downloadable.length ? downloadable : pool
  const chosen = selectedPool.reduce((best, candidate) => (candidate.size || 0) > (best.size || 0) ? candidate : best)
  return [chosen, candidates.filter((candidate) => candidate !== chosen)]
}

interface ParsedEpisode {
  episode: number
  season: number | null
}

function episodeFromFilename(name: string): ParsedEpisode | null {
  // Opening/ending theme clips are extras, never episodes. Keeping them unparsed
  // lets scopeReleaseToPart treat them as cour extras instead of mis-reading the
  // "NCOP 01" / "NCED1" counters as absolute episode numbers.
  if (/NCOP|NCED/i.test(name)) return null
  const standard = name.match(/S(\d{1,3})E(\d{1,3}(?:\.\d+)?)/i)
  if (standard) return { season: Number(standard[1]), episode: Number(standard[2]) }
  const named = name.match(/(?:\bSeason\b|\bEpisode\b|\bEp\.?)[ ._-]*(\d{1,3}(?:\.\d+)?)(?=[ ._[\]()-]|$)/i)
  if (named) return { season: null, episode: Number(named[1]) }
  // Absolute episode numbering with no season/episode keyword, e.g.
  // "[Thighs] Mushoku Tensei - 05 (BD 1080p ...).mkv". This is a common whole-season
  // encode layout: the first standalone 1-3 digit value (optional half-episode) after
  // the title is the absolute episode number. The trailing boundary keeps resolution
  // tags such as "1080p" (a 4-digit run) from being mistaken for an episode.
  const absolute = name.match(/(?:^|[\s_-])(\d{1,3}(?:\.\d+)?)(?=[\s(.\]]|$)/)
  return absolute ? { season: null, episode: Number(absolute[1]) } : null
}

function extraBelongsToPart(name: string, partNumber: number): boolean {
  const padded = String(partNumber).padStart(2, '0')
  return new RegExp(`(?:P(?:art)?[ ._-]*0?${partNumber}\\b.*(?:NCOP|NCED)|(?:NCOP|NCED)[ ._-]*${padded}\\b)`, 'i').test(name)
}

/**
 * Restrict downloads to regular episodes. For split cours this also scopes a
 * whole-season torrent to the current cour; for normal seasons it removes
 * specials, extras, and other files when the full episode set is identifiable.
 */
export function scopeReleaseToPart(
  release: ReleaseCandidate,
  episodeCount: number | null | undefined,
  partIndex: number,
  partCount: number,
  episodeOffset?: number,
  targetSeason?: number,
): ReleaseCandidate {
  const files = release.source_files || []
  if (!episodeCount || episodeCount <= 0 || !files.length) return release

  const parsed = files.map((file) => ({ file, parsed: episodeFromFilename(file.name) }))
  const seasonFrequency = new Map<number, number>()
  for (const item of parsed) {
    const season = item.parsed?.season
    if (season && season > 0 && Number.isInteger(item.parsed?.episode)) seasonFrequency.set(season, (seasonFrequency.get(season) || 0) + 1)
  }
  // A positive SxxE season wins when present; otherwise the torrent uses absolute
  // numbering (season null) and we scope on those files, ignoring S00 specials.
  const primarySeason = targetSeason !== undefined && seasonFrequency.has(targetSeason)
    ? targetSeason
    : [...seasonFrequency].sort((left, right) => right[1] - left[1])[0]?.[0] ?? null
  const inScope = (season: number | null): boolean => primarySeason !== null ? season === primarySeason : season === null
  const episodeNumbers = [...new Set(
    parsed
      .filter((item) => item.parsed && Number.isInteger(item.parsed.episode) && inScope(item.parsed.season))
      .map((item) => item.parsed!.episode),
  )].sort((left, right) => left - right)
  const splitSeason = partCount > 1
  if (splitSeason ? episodeNumbers.length <= episodeCount : episodeNumbers.length < episodeCount) return release

  const start = splitSeason ? (episodeOffset ?? partIndex * episodeCount) : 0
  const selectedNumbers = episodeNumbers.slice(start, start + episodeCount)
  if (!selectedNumbers.length) return release
  const selected = new Set(selectedNumbers)
  const partNumber = partIndex + 1
  const selectedEpisodeFiles = parsed.filter(({ parsed: episode }) =>
    episode && selected.has(episode.episode) && inScope(episode.season),
  )
  const selectedEpisodeFileSet = new Set(selectedEpisodeFiles.map(({ file }) => file))
  if (!splitSeason) {
    if (selectedEpisodeFiles.length === files.length) return release
    return {
      ...release,
      size: selectedEpisodeFiles.reduce((total, { file }) => total + file.length, 0),
      file_count: selectedNumbers.length,
      selected_files: selectedEpisodeFiles.map(({ file }) => file.name),
    }
  }
  const scopedFiles = parsed.filter(({ file, parsed: episode }) =>
    selectedEpisodeFileSet.has(file) ||
    (!episode && extraBelongsToPart(file.name, partNumber)),
  )
  if (!scopedFiles.length) return release

  return {
    ...release,
    size: scopedFiles.reduce((total, { file }) => total + file.length, 0),
    file_count: selectedNumbers.length,
    selected_files: selectedEpisodeFiles.map(({ file }) => file.name),
  }
}

export function releaseDict(kind: string, release: JsonObject, part?: string | null, url?: string): JsonObject {
  const result: JsonObject = {
    kind, releaseGroup: release.releaseGroup, tracker: release.tracker, quality: release.quality,
    tags: release.tags || [], dual_audio: Boolean(release.dual_audio), size: release.size || 0,
    info_hashes: [...(release.info_hashes || [])], downloadable: isDownloadable(release),
    // SeaDex's own Best flag. pickBest falls back to an Alt when nothing is
    // flagged (e.g. the true best is only a "theoreticalBest" note with no
    // torrent), so kind === 'best' alone doesn't mean SeaDex recommends it.
    is_best: Boolean(release.is_best),
  }
  if (part) result.part = part
  if (url) result.url = url
  if (release.selected_files?.length) result.selected_files = [...release.selected_files]
  return result
}

export function seadexSlot(entry: JsonObject, season: number): JsonObject | null {
  const direct = entry.seasons?.[season]
  if (direct?.candidates?.length) return direct
  const buckets = Object.entries(entry.seasons || {}).filter(([, value]: [string, any]) => value.candidates?.length)
  if (!buckets.length) return null
  buckets.sort(([left], [right]) => Math.abs(Number(left) - season) - Math.abs(Number(right) - season) || Number(left) - Number(right))
  return buckets[0][1] as JsonObject
}

export function entryParts(entry: JsonObject): JsonObject[] {
  return entry.parts || [{ id: entry.id, episodeCount: entry.episodeCount, title: null }]
}

/**
 * AniList tells us which entries form a split season, while Sonarr's episode
 * list is sourced from TVDB and is authoritative for the episodes in it.
 */
export function effectiveSeasonParts(local: JsonObject, parts: JsonObject[]): JsonObject[] {
  const episodeNumbers = [...new Set<number>(
    (local.episode_numbers || [])
      .map(Number)
      .filter((episode: number) => Number.isInteger(episode) && episode > 0),
  )].sort((left, right) => left - right)
  if (!episodeNumbers.length || !parts.length) return parts

  if (parts.length === 1) {
    return [{ ...parts[0], episodeCount: episodeNumbers.length, episodeNumbers }]
  }

  // Earlier AniList counts define the cour boundaries. The final cour gets
  // every TVDB episode that remains, correcting stale AniList season totals.
  let offset = 0
  return parts.map((part, index) => {
    const isLast = index === parts.length - 1
    const boundaryCount = Math.max(0, Number(part.episodeCount || 0))
    const partEpisodes = isLast
      ? episodeNumbers.slice(offset)
      : episodeNumbers.slice(offset, offset + boundaryCount)
    offset += partEpisodes.length
    return { ...part, episodeCount: partEpisodes.length, episodeNumbers: partEpisodes }
  })
}

export function orderedPartReleases(best: ReleaseCandidate, alternatives: ReleaseCandidate[]): Array<['best' | 'alt', ReleaseCandidate]> {
  const byGroup = new Map<string, ReleaseCandidate>()
  for (const release of [best, ...alternatives]) {
    const key = release.releaseGroup.trim().toLowerCase()
    const current = byGroup.get(key)
    if (!current || (isDownloadable(release) && !isDownloadable(current))) byGroup.set(key, release)
  }
  const bestKey = best.releaseGroup.trim().toLowerCase()
  const ordered = [bestKey, ...[...byGroup.keys()].filter((key) => key !== bestKey)]
  return ordered.map((key) => [key === bestKey || byGroup.get(key)!.is_best ? 'best' : 'alt', byGroup.get(key)!])
}

export function commonBestRelease(resolved: JsonObject[], localGroups: Set<string>): ReleaseCandidate | null {
  if (resolved.length < 2) return null
  let common: Set<string> | null = null
  const releases = new Map<string, ReleaseCandidate>()
  for (const part of resolved) {
    const keys = new Set<string>()
    for (const release of [part.best, ...part.alts] as ReleaseCandidate[]) {
      if (!release.is_best || !isDownloadable(release) || !localGroups.has(release.releaseGroup.trim().toLowerCase())) continue
      const hashes = release.info_hashes.filter((hash) => /^[0-9a-f]{40}$/i.test(hash)).map((hash) => hash.toLowerCase()).sort()
      if (!hashes.length) continue
      const key = `${release.releaseGroup.trim().toLowerCase()}\0${hashes.join('\0')}`
      keys.add(key); if (!releases.has(key)) releases.set(key, release)
    }
    if (common === null) common = keys
    else {
      const intersection = new Set<string>()
      for (const key of common as Set<string>) if (keys.has(key)) intersection.add(key)
      common = intersection
    }
    if (!common.size) return null
  }
  const commonKeys = common as Set<string>
  return [...commonKeys].map((key) => releases.get(key)!).reduce<ReleaseCandidate | null>((best, release) => !best || release.size > best.size ? release : best, null)
}

export function partBestGroups(part: JsonObject): Set<string> {
  return new Set(orderedPartReleases(part.best, part.alts).filter(([kind]) => kind === 'best').map(([, release]) => release.releaseGroup.trim().toLowerCase()))
}

/**
 * Sonarr only learns a release group from the end of the original file name,
 * so many imports (folder-style names, "- B00BA" with zeros for O's, titles
 * that parse as a group) end up with no group or a wrong one - and Companion
 * then can never see that a SeaDex release is already in the library. A
 * hardlinked or copied import has exactly the byte size of the file inside the
 * SeaDex torrent (SeaDex publishes every file's length), so matching sizes proves which release an episode came from
 * regardless of what it is called.
 */
export interface ReleaseFileSizes { group: string; sizes: Set<number> }
const MIN_SIZE_MATCH_BYTES = 5 * 1024 * 1024

export function applySizeMatchedGroups(local: JsonObject, releases: ReleaseFileSizes[]): JsonObject {
  const sizesByEpisode = Object.entries((local.file_sizes_by_episode || {}) as Record<string, unknown>)
    .map(([episode, sizes]) => [Number(episode), (Array.isArray(sizes) ? sizes : []).map(Number).filter((size) => size >= MIN_SIZE_MATCH_BYTES)] as const)
    .filter(([episode, sizes]) => episode > 0 && sizes.length > 0)
  if (!sizesByEpisode.length || !releases.length) return local
  const groupsByEpisode = new Map<string, Set<number>>(
    Object.entries((local.groups_by_episode || {}) as Record<string, unknown[]>).map(([group, episodes]) => [group, new Set(episodes.map(Number))]),
  )
  const canonical = new Map([...groupsByEpisode.keys()].map((group) => [group.toLowerCase(), group]))
  let changed = false
  for (const release of releases) {
    const group = String(release.group || '').trim()
    if (!group || !release.sizes.size) continue
    const key = canonical.get(group.toLowerCase()) || group
    for (const [episode, sizes] of sizesByEpisode) {
      if (!sizes.some((size) => release.sizes.has(size))) continue
      const episodes = groupsByEpisode.get(key) || new Set<number>()
      if (!episodes.has(episode)) { episodes.add(episode); changed = true }
      groupsByEpisode.set(key, episodes); canonical.set(key.toLowerCase(), key)
    }
  }
  if (!changed) return local
  const seen = new Set<string>()
  const groups = [...((local.groups || []) as string[]), ...groupsByEpisode.keys()].filter((group) => {
    const key = group.toLowerCase(); if (seen.has(key)) return false; seen.add(key); return true
  })
  return {
    ...local, groups,
    groups_by_episode: Object.fromEntries([...groupsByEpisode].map(([group, episodes]) => [group, [...episodes].sort((left, right) => left - right)])),
  }
}

/**
 * Byte sizes of every file in the finished torrents Companion added (tagged
 * "seadex"). SeaDex changes its picks and lists some torrents under another
 * entry, so this - not the current listing - is what proves "I already
 * downloaded this and imported it".
 */
export async function qbDownloadedFileSizes(config: Config): Promise<Set<number>> {
  const torrents = (await qbGetTorrents(config)).filter((torrent) =>
    Number(torrent.progress || 0) >= 0.999 && String(torrent.tags || '').split(',').some((tag) => tag.trim().toLowerCase() === 'seadex'))
  const sizes = new Set<number>()
  let failed = 0
  for (let start = 0; start < torrents.length; start += 8) {
    await Promise.all(torrents.slice(start, start + 8).map(async (torrent) => {
      for (let attempt = 0; attempt < 3; attempt++) {
        try {
          const response = await qbRequest(config, `/api/v2/torrents/files?hash=${encodeURIComponent(String(torrent.hash))}`)
          if (response.status !== 200) throw new Error(`HTTP ${response.status}`)
          for (const file of JSON.parse(await response.text()) as JsonObject[]) {
            if (Number(file.size || 0) >= MIN_SIZE_MATCH_BYTES) sizes.add(Number(file.size))
          }
          return
        } catch { await sleep(1000 * (attempt + 1)) }
      }
      failed += 1
    }))
  }
  if (failed) log('WARNING', `Could not read the file list of ${failed} downloaded SeaDex torrent(s)`)
  return sizes
}

/**
 * True when any episode of the season has a file that came out of a downloaded
 * SeaDex torrent. One import is enough: the season is kept and unmonitored, so
 * it is never offered for download again.
 */
export function seasonCameFromDownloads(local: JsonObject, downloaded: Set<number>): boolean {
  const episodes = ((local.episode_numbers || []) as unknown[]).map(Number).filter((episode) => episode > 0)
  const files = (local.file_sizes_by_episode || {}) as Record<string, unknown[]>
  return episodes.length > 0 && downloaded.size > 0 &&
    episodes.some((episode) => (files[String(episode)] || []).some((size) => downloaded.has(Number(size))))
}

export interface PartOwnership {
  have: Record<string, string[]>
  owned: Record<string, string[]>
  sizes: Record<string, number>
  precise: boolean
}

export function localPartOwnership(local: JsonObject, parts: JsonObject[]): PartOwnership {
  const groups: string[] = [...(local.groups || [])]
  const episodeEntries = Object.entries(local.groups_by_episode || {})
    .map(([group, episodes]) => [group, new Set((episodes as unknown[]).map(Number).filter((episode) => episode > 0))] as const)
    .filter(([, episodes]) => episodes.size > 0)
  const precise = episodeEntries.length > 0
  const have: Record<string, string[]> = {}
  const owned: Record<string, string[]> = {}
  const sizes: Record<string, number> = {}
  const episodeSizes = new Map(
    Object.entries(local.sizes_by_episode || {}).map(([episode, size]) => [Number(episode), Number(size || 0)]),
  )
  const hasEpisodeSizes = episodeSizes.size > 0
  let offset = 0

  for (const [index, part] of parts.entries()) {
    const label = parts.length > 1 ? `Cour ${index + 1}` : ''
    const count = Number(part.episodeCount || 0)
    const explicitEpisodes = Array.isArray(part.episodeNumbers)
      ? part.episodeNumbers.map(Number).filter((episode: number) => Number.isInteger(episode) && episode > 0)
      : null
    const expected = explicitEpisodes || Array.from({ length: count }, (_, episodeIndex) => offset + episodeIndex + 1)
    if (!precise) {
      have[label] = [...groups].sort()
      owned[label] = [...groups].sort()
      sizes[label] = parts.length > 1 ? 0 : Number(local.size || 0)
      offset += count
      continue
    }
    have[label] = episodeEntries
      .filter(([, episodes]) => expected.some((episode) => episodes.has(episode)))
      .map(([group]) => group)
      .sort()
    owned[label] = episodeEntries
      .filter(([, episodes]) => expected.length > 0 && expected.every((episode) => episodes.has(episode)))
      .map(([group]) => group)
      .sort()
    sizes[label] = expected.reduce((total, episode) => total + (episodeSizes.get(episode) || 0), 0)
    offset += count
  }
  const totalExpectedEpisodes = parts.reduce((total, part) => total + Number(part.episodeCount || 0), 0)
  const localSize = Number(local.size || 0)
  // The proportional estimate is only a stand-in for when per-episode file
  // sizes are unavailable. When episode sizes exist, a part summing to zero
  // means it is genuinely unowned, so leave it at zero.
  if (parts.length > 1 && localSize > 0 && totalExpectedEpisodes > 0 && !hasEpisodeSizes) {
    for (const [index, part] of parts.entries()) {
      const label = `Cour ${index + 1}`
      if (!sizes[label]) sizes[label] = localSize * Number(part.episodeCount || 0) / totalExpectedEpisodes
    }
  }
  return { have, owned, sizes, precise }
}

export async function loadLocalLibrary(config: Config, scope: ScanScope = {}): Promise<{ items: JsonObject[]; sourceErrors: Record<string, string> }> {
  const items: JsonObject[] = []
  const sourceErrors: Record<string, string> = {}
  const scoped = Boolean(scope.sonarrIds || scope.radarrIds)
  const scanSonarr = Boolean(config.sonarr_url && config.sonarr_key && (!scoped || Boolean(scope.sonarrIds?.length)))
  const scanRadarr = Boolean(config.radarr_url && config.radarr_key && (!scoped || Boolean(scope.radarrIds?.length)))
  if (scanSonarr) {
    try { items.push(...await localItems({ ...config, radarr_url: '', radarr_key: '' }, scope)) }
    catch (error) { if (error instanceof DOMException && error.name === 'AbortError') throw error; sourceErrors.Sonarr = errorMessage(error) }
  }
  if (scanRadarr) {
    try { items.push(...await localItems({ ...config, sonarr_url: '', sonarr_key: '' }, scope)) }
    catch (error) { if (error instanceof DOMException && error.name === 'AbortError') throw error; sourceErrors.Radarr = errorMessage(error) }
  }
  if (!items.length && Object.keys(sourceErrors).length === Number(scanSonarr) + Number(scanRadarr) && Object.keys(sourceErrors).length > 0) throw new Error(Object.entries(sourceErrors).map(([source, message]) => `${source}: ${message}`).join('; '))
  return { items, sourceErrors }
}

export interface ScanDependencies {
  seadexBest?: typeof seadexBest
  localItems?: (config: Config, scope?: ScanScope) => Promise<JsonObject[]>
  downloadedSizes?: (config: Config) => Promise<Set<number>>
  anilistChain?: typeof anilistChain
  loadCache?: typeof loadCache
  saveLastResults?: typeof saveLastResults
  autoNotifyNew?: typeof autoNotifyNew
  loadUserRules?: typeof loadUserRules
  recordScanHistory?: (previous: JsonObject[], current: JsonObject[], runAt: string, file?: string, trigger?: ScanTrigger, metadata?: { durationSeconds?: number; scannedTitles?: number; sourceErrors?: Record<string, string>; outcome?: ScanHistoryEntry['outcome']; error?: string }) => ScanHistoryEntry
  syncSonarrSeasonMonitoring?: typeof syncSonarrSeasonMonitoring
  checkpointIntervalMs?: number
  saveScanProgress?: typeof saveScanProgress
  loadScanProgress?: typeof loadScanProgress
  catalogRows?: (config: Config | JsonObject, best: Map<number, JsonObject>, allResults: JsonObject[], items: JsonObject[]) => Promise<JsonObject[]>
}

/** How often an in-progress scan's results are written to disk (see the checkpoint comment in runScan). */
export const CHECKPOINT_INTERVAL_MS = 20_000

/**
 * Unmonitors (in Sonarr) any season this scan just tagged "best quality" -
 * Sonarr's own search/upgrade behavior would otherwise be free to replace a
 * release the user is already happy with. Only the season is touched; the
 * series' own monitored flag is left alone so new seasons still get picked
 * up. This is one-way by design: a season stays unmonitored even if a later
 * scan finds an even better release - re-monitoring it is left to the user,
 * the same way they'd have to notice and act on a Sonarr-only upgrade today.
 */
export async function syncSonarrSeasonMonitoring(config: Config, results: JsonObject[]): Promise<void> {
  if (!config.sonarr_url || !config.sonarr_key || config.sonarr_unmonitor_best === false) return
  const seasonsBySeries = new Map<number, Set<number>>()
  for (const result of results) {
    if (result.arr !== 'Sonarr' || result.status !== 'best') continue
    const season = Number(result.season)
    if (!Number.isInteger(season) || season <= 0) continue
    const match = String(result.library_key || '').match(/^Sonarr:item(\d+)$/)
    if (!match) continue
    const seriesId = Number(match[1])
    const seasons = seasonsBySeries.get(seriesId) || new Set<number>()
    seasons.add(season)
    seasonsBySeries.set(seriesId, seasons)
  }
  const base = arrApiUrl(config.sonarr_url)
  for (const [seriesId, seasons] of seasonsBySeries) {
    try {
      const series = await api(`${base}/series/${seriesId}`, config.sonarr_key)
      let changed = false
      for (const season of series.seasons || []) {
        if (seasons.has(Number(season.seasonNumber)) && season.monitored) { season.monitored = false; changed = true }
      }
      if (!changed) continue
      const response = await fetchWithTimeout(`${base}/series/${seriesId}`, {
        method: 'PUT', headers: { 'Content-Type': 'application/json', 'X-Api-Key': config.sonarr_key },
        body: JSON.stringify(series),
      }, 30_000)
      if (!response.ok) {
        const detail = (await response.text()).slice(0, 160)
        throw new Error(`HTTP ${response.status}${detail ? `: ${detail}` : ''}`)
      }
      const seasonLabels = [...seasons].sort((left, right) => left - right).map((season) => `S${String(season).padStart(2, '0')}`).join(', ')
      log('INFO', `Unmonitored ${seasonLabels} for "${series.title}" in Sonarr (already have the best release)`)
    } catch (error) {
      log('WARNING', `Could not update Sonarr season monitoring for series ${seriesId}: ${errorMessage(error)}`)
    }
  }
}

export async function runScan(config: Config | JsonObject, dependencies: ScanDependencies = {}, trigger: ScanTrigger = 'manual', scope: ScanScope = {}, resume = false): Promise<void> {
  const started = Date.now()
  const previousState = getState()
  const controller = new AbortController()
  activeScanController = controller
  let stage = 'initializing'
  let checkpointed = false
  try {
    const enabledSources = [config.sonarr_url && config.sonarr_key ? 'Sonarr' : '', config.radarr_url && config.radarr_key ? 'Radarr' : ''].filter(Boolean)
    log('INFO', `Scan started (trigger: ${trigger}; sources: ${enabledSources.join(', ') || 'none configured'}; Discord notifications: ${config.notify_enabled && config.webhook ? 'enabled' : 'disabled'})`)
    setState({ running: true, cancelled: false, trigger, source_errors: {}, error: null, progress: 0, total: 0, message: 'Loading SeaDex best releases…' })
    stage = 'loading the SeaDex catalog'
    const best = await (dependencies.seadexBest || seadexBest)()
    log('INFO', `SeaDex catalog loaded: ${best.size} best-release entr${best.size === 1 ? 'y' : 'ies'}`)
    setState({ message: 'Loading local library…' })
    stage = 'loading the Sonarr/Radarr library'
    const loaded = dependencies.localItems ? { items: await dependencies.localItems(config as Config, scope), sourceErrors: {} } : await loadLocalLibrary(config as Config, scope)
    const items = loaded.items
    const sourceErrors = loaded.sourceErrors
    const sourceCounts = items.reduce<Record<string, number>>((counts, item) => {
      const source = String(item.arr || 'Unknown')
      counts[source] = (counts[source] || 0) + 1
      return counts
    }, {})
    const sourceDetails = Object.entries(sourceCounts).map(([source, count]) => `${source}=${count}`).join(', ')
    log('INFO', `Local library loaded: ${items.length} item${items.length === 1 ? '' : 's'}${sourceDetails ? ` (${sourceDetails})` : ''}`)
    setState({ total: items.length })
    const cache = (dependencies.loadCache || loadCache)()
    const previousResults = (previousState.results.length ? previousState.results : loadLastResults()?.results || []) as JsonObject[]
    const rules = (dependencies.loadUserRules || loadUserRules)()
    const scopedKeys = new Set([...(scope.sonarrIds || []).map((id) => `Sonarr:item${id}`), ...(scope.radarrIds || []).map((id) => `Radarr:item${id}`)])
    const retainedResults = previousResults.filter((result) => {
      const source = String(result.arr || '')
      if (sourceErrors[source]) return true
      if (scopedKeys.size > 0) return !scopedKeys.has(String(result.library_key || ''))
      return !['Sonarr', 'Radarr'].includes(source)
    })
    const results: JsonObject[] = []
    let downloaded = new Set<number>()
    // Tests that mock the library must not reach a real qBittorrent.
    const readDownloads = dependencies.downloadedSizes || (dependencies.localItems ? null : qbDownloadedFileSizes)
    if (readDownloads && config.qbittorrent_url) {
      setState({ message: 'Reading downloaded SeaDex torrents…' })
      try { downloaded = await readDownloads(config as Config) }
      catch (error) { log('WARNING', `Could not read downloaded SeaDex torrents from qBittorrent: ${errorMessage(error)}`) }
    }
    // The disk copy of scan results was previously only written once, after
    // the whole loop finished - a container restart mid-scan (e.g. pulling a
    // new image) killed the process before that ever happened, discarding
    // every title already resolved this run even though most of them
    // succeeded. Checkpoint the in-progress results to disk periodically so a
    // restart resumes from something close to where it left off instead of
    // from nothing. last_run is deliberately left at its previous value -
    // only a scan that actually finishes counts as "completed".
    const checkpointIntervalMs = dependencies.checkpointIntervalMs ?? CHECKPOINT_INTERVAL_MS
    let lastCheckpointAt = Date.now()
    // A checkpointed result is not enough on its own to skip re-processing an
    // item on the *next* scan attempt - that would also skip a legitimate
    // rescan's upgrade checks. processedLibraryKeys is the separate, explicit
    // "Continue scan" record: only consulted when the caller passed
    // resume=true (the user clicked Continue scan, not Scan library).
    const priorProgress = resume ? (dependencies.loadScanProgress || loadScanProgress)() : null
    const alreadyProcessed = new Set(priorProgress?.processedLibraryKeys || [])
    const processedLibraryKeys: string[] = [...alreadyProcessed]
    const progressStartedAt = priorProgress?.startedAt || new Date(started).toISOString()
    if (resume && alreadyProcessed.size) log('INFO', `Continuing scan: ${alreadyProcessed.size} of ${items.length} item${items.length === 1 ? '' : 's'} already done`)
    const checkpoint = (allResults: JsonObject[]) => {
      const now = Date.now()
      if (now - lastCheckpointAt < checkpointIntervalMs) return
      lastCheckpointAt = now
      try {
        (dependencies.saveLastResults || saveLastResults)(allResults, previousState.last_run)
        ;(dependencies.saveScanProgress || saveScanProgress)({ trigger, processedLibraryKeys: [...processedLibraryKeys], totalItems: items.length, startedAt: progressStartedAt })
        checkpointed = true
      } catch (error) { log('WARNING', `Could not checkpoint in-progress scan results: ${errorMessage(error)}`) }
    }
    stage = 'resolving library titles'
    for (const [itemIndex, item] of items.entries()) {
      if (controller.signal.aborted) throw new DOMException('Scan cancelled', 'AbortError')
      setState({ progress: itemIndex, message: `Resolving: ${item.title}` })
      const arrUrl = arrItemUrl(config, item)
      const libraryKey = libraryItemKey(item)
      if (alreadyProcessed.has(libraryKey)) {
        const carried = previousResults.filter((result) => String(result.library_key || '') === libraryKey)
        results.push(...carried)
        setState({ progress: itemIndex + 1, results: [...retainedResults, ...results] })
        continue
      }
      const mappingId = rules.mappings[libraryKey]
      let chain: ChainEntry[]
      try {
        chain = await (dependencies.anilistChain || anilistChain)(item.title, cache, {}, mappingId)
      } catch (error) {
        // A single title's AniList lookup can fail outright during an AniList
        // outage (bulk 404s). Don't let it abort the whole scan and discard
        // everything resolved so far — carry the item's previous result
        // forward (if any) and keep going; it'll be retried next scan.
        log('WARNING', `AniList lookup failed for "${item.title}", keeping previous result and continuing: ${errorMessage(error)}`)
        const carried = previousResults.filter((result) => String(result.library_key || '') === libraryKey)
        results.push(...carried)
        setState({ progress: itemIndex + 1, results: [...retainedResults, ...results] })
        processedLibraryKeys.push(libraryKey)
        checkpoint([...retainedResults, ...results])
        continue
      }
      const seasonEntries = Object.entries(item.seasons).map(([season, local]) => [Number(season), local as JsonObject] as const).sort(([a], [b]) => a - b)
      if (!chain.length) {
        log('WARNING', `${mappingId ? `Manual AniList override ${mappingId} produced no match for` : 'No AniList match for'}: ${item.title}`)
        for (const [season, local] of seasonEntries) results.push({
          key: `${item.arr}:item${item.id}:${season}:missing`, group_id: null, arr: item.arr, title: item.title,
          library_key: libraryKey, mapping_override: Boolean(mappingId),
          season, status: 'missing', have: [...local.groups].sort(), local_size: local.size || 0,
          best_group: null, best_size: 0, releases: [], url: null, notes: null, image: null,
          banner: null, anilist_id: null, arr_url: arrUrl,
        })
        setState({ progress: itemIndex + 1, results: [...results] })
        processedLibraryKeys.push(libraryKey)
        checkpoint([...retainedResults, ...results])
        continue
      }
      for (const [season, local] of seasonEntries) {
        let localGroups: string[] = local.groups
        setState({ message: `Resolving: ${item.title} (${season ? `S${String(season).padStart(2, '0')}` : 'Movie'})` })
        const entry = season >= 1 && season <= chain.length ? chain[season - 1] : chain[0]
        const alid = entry.id
        const parts = effectiveSeasonParts(local, entryParts(entry))
        let partOwnership = localPartOwnership(local, parts)
        const common: JsonObject = {
          group_id: chain[0].id, arr: item.arr, title: item.title, season, have: [...localGroups].sort(),
          library_key: libraryKey, mapping_override: Boolean(mappingId),
          have_by_part: partOwnership.have, owned_by_part: partOwnership.owned, precise_part_ownership: partOwnership.precise,
          local_size_by_part: partOwnership.sizes,
          local_size: local.size || 0, url: null, notes: null, image: entry.cover || null,
          banner: entry.banner || null, anilist_id: alid, arr_url: arrUrl,
        }
        const resolved: JsonObject[] = []
        const sources: JsonObject[] = []
        const unavailableParts: JsonObject[] = []
        let missingPart = false; let uncoveredPart = false
        let episodeOffset = 0
        for (const [partIndex, part] of parts.entries()) {
          const currentEpisodeOffset = episodeOffset
          episodeOffset += Number(part.episodeCount || 0)
          const label = parts.length > 1 ? `Cour ${partIndex + 1}` : null
          const source = best.get(part.id)
          if (!source) {
            missingPart = true
            unavailableParts.push({ label: label || (season ? `S${String(season).padStart(2, '0')}` : 'Movie'), reason: 'Not listed on SeaDex' })
            continue
          }
          sources.push({ label: label || 'releases.moe', url: source.url })
          const slot = seadexSlot(source, season)
          if (!slot) {
            uncoveredPart = true
            unavailableParts.push({ label: label || (season ? `S${String(season).padStart(2, '0')}` : 'Movie'), reason: 'No releases available on SeaDex' })
            continue
          }
          const [selected, alternatives] = pickBest(slot.candidates, part.episodeCount)
          if (!selected) {
            uncoveredPart = true
            unavailableParts.push({ label: label || (season ? `S${String(season).padStart(2, '0')}` : 'Movie'), reason: 'No release candidates available' })
            continue
          }
          resolved.push({
            label,
            source,
            best: scopeReleaseToPart(selected, part.episodeCount, partIndex, parts.length, currentEpisodeOffset, season),
            alts: alternatives.map((release) => scopeReleaseToPart(release, part.episodeCount, partIndex, parts.length, currentEpisodeOffset, season)),
          })
        }
        // Recognise releases Sonarr could not attribute (blank/wrong group) by
        // matching file sizes against the file lengths SeaDex publishes.
        if (resolved.length && Object.keys(local.file_sizes_by_episode || {}).length) {
          const matchable: ReleaseFileSizes[] = resolved.flatMap((part) => [part.best, ...part.alts] as ReleaseCandidate[])
            .map((release) => ({ group: release.releaseGroup, sizes: new Set((release.source_files || []).map((file) => Number(file.length || 0)).filter((size) => size > 0)) }))
          const augmented = applySizeMatchedGroups(local, matchable)
          if (augmented !== local) {
            partOwnership = localPartOwnership(augmented, parts)
            localGroups = augmented.groups
            Object.assign(common, {
              have: [...localGroups].sort(), have_by_part: partOwnership.have, owned_by_part: partOwnership.owned,
              precise_part_ownership: partOwnership.precise, local_size_by_part: partOwnership.sizes,
            })
            log('INFO', `Size match: ${item.title} S${String(season).padStart(2, '0')} recognised by file size (Sonarr reported ${(local.groups || []).join(', ') || 'no group'})`)
          }
        }
        common.urls = sources
        common.anilist_ids = parts.map((part) => part.id)
        common.unavailable_parts = unavailableParts
        common.notes_by_part = Object.fromEntries(resolved.map((part) => [part.label || '', part.source.notes || '-']))
        if (sources.length) {
          common.url = sources[0].url
          const notes = [...new Set(resolved.map((part) => part.source.notes || '-').filter((note) => note !== '-'))]
          common.notes = notes.length ? notes.join('\n') : '-'
        }
        if (!resolved.length && missingPart) {
          results.push({ ...common, key: `${item.arr}:${alid}:${season}:missing`, status: 'missing', best_group: null, best_size: 0, releases: [] })
          continue
        }
        if (!resolved.length && uncoveredPart) {
          results.push({ ...common, key: `${item.arr}:${alid}:${season}:uncovered`, status: 'uncovered', best_group: null, best_size: 0, releases: [] })
          continue
        }
        const partiallyResolved = missingPart || uncoveredPart || resolved.length !== parts.length
        const bestGroups = [...new Set(resolved.map((part) => part.best.releaseGroup))]
        let bestGroup = bestGroups.join(' + ')
        let bestSize = resolved.reduce((sum, part) => sum + (part.best.size || 0), 0)
        const localGroupKeys = new Set(localGroups.map((group) => group.toLowerCase()))
        const fullyOwnedByPart = resolved.map((part) => new Set<string>((partOwnership.owned[part.label || ''] || []).map((group) => group.toLowerCase())))
        let ownsAllBest = resolved.every((part, index) => [...partBestGroups(part)].some((group) => fullyOwnedByPart[index].has(group)))
        const commonOwnedGroups = fullyOwnedByPart.length
          ? [...fullyOwnedByPart.slice(1).reduce((commonGroups, groups) => new Set([...commonGroups].filter((group) => groups.has(group))), fullyOwnedByPart[0])]
          : [...localGroupKeys]
        const commonBest = commonBestRelease(resolved, new Set(commonOwnedGroups))
        if (commonBest) { bestGroup = commonBest.releaseGroup; bestSize = commonBest.size || 0; ownsAllBest = true }
        const releases: JsonObject[] = []
        if (seasonCameFromDownloads(local, downloaded)) {
          // Already downloaded through SeaDex and imported: it is theirs, keep it
          // (and unmonitor it) even if SeaDex has since changed its pick.
          for (const part of resolved) for (const [kind, release] of orderedPartReleases(commonBest || part.best, part.alts)) releases.push(releaseDict(kind, release, part.label, part.source.url))
          results.push({ ...common, key: `${item.arr}:${alid}:${season}:${bestGroup}`, status: 'best', owned_download: true, best_group: bestGroup, best_size: bestSize, releases })
          continue
        }
        if (partiallyResolved) {
          for (const part of resolved) for (const [kind, release] of orderedPartReleases(part.best, part.alts)) releases.push(releaseDict(kind, release, part.label, part.source.url))
          results.push({ ...common, key: `${item.arr}:${alid}:${season}:${bestGroup}`, status: 'partial', upgrade_available: !ownsAllBest, best_group: bestGroup, best_size: bestSize, releases })
        } else if (ownsAllBest) {
          for (const part of resolved) for (const [kind, release] of orderedPartReleases(commonBest || part.best, part.alts)) releases.push(releaseDict(kind, release, part.label, part.source.url))
          results.push({ ...common, key: `${item.arr}:${alid}:${season}:${bestGroup}`, status: 'best', best_group: bestGroup, best_size: bestSize, releases })
        } else {
          for (const part of resolved) for (const [kind, release] of orderedPartReleases(part.best, part.alts)) releases.push(releaseDict(kind, release, part.label, part.source.url))
          results.push({ ...common, key: `${item.arr}:${alid}:${season}:${bestGroup}`, status: 'upgrade', best_group: bestGroup, best_size: bestSize, releases })
        }
      }
      setState({ progress: itemIndex + 1, results: [...retainedResults, ...results] })
      processedLibraryKeys.push(libraryKey)
      checkpoint([...retainedResults, ...results])
    }
    if (controller.signal.aborted) throw new DOMException('Scan cancelled', 'AbortError')
    // SeaDex titles that aren't in the library at all. Only on a full scan with
    // every source loaded - otherwise an unreachable Sonarr/Radarr would make
    // everything in it look "not in library". Tests inject mocks for the
    // catalogue/library, so the real (networked) step only runs in production.
    let catalogRows: JsonObject[] = []
    const catalogStep = dependencies.catalogRows || (dependencies.seadexBest || dependencies.localItems ? null : catalogRowsForScan)
    if (catalogStep && !scopedKeys.size && !Object.keys(sourceErrors).length && enabledSources.length) {
      stage = 'listing SeaDex titles not in your library'
      setState({ message: 'Listing SeaDex titles not in your library…' })
      try { catalogRows = await catalogStep(config, best, [...retainedResults, ...results], items) }
      catch (error) { log('WARNING', `Could not list SeaDex titles that are not in your library: ${errorMessage(error)}`) }
      if (controller.signal.aborted) throw new DOMException('Scan cancelled', 'AbortError')
    }
    const lastRun = timestamp()
    const finalResults = applyUserRulesToResults([...retainedResults, ...results, ...catalogRows], rules)
    setState({ progress: items.length, message: Object.keys(sourceErrors).length ? 'Done with integration errors' : 'Done', results: finalResults, last_run: lastRun, source_errors: sourceErrors })
    stage = 'saving scan results'
    ;(dependencies.saveLastResults || saveLastResults)(finalResults, lastRun)
    ;(dependencies.saveScanProgress || saveScanProgress)(null)
    try {
      const metadata = { durationSeconds: Math.round((Date.now() - started) / 100) / 10, scannedTitles: items.length, sourceErrors }
      if (dependencies.recordScanHistory) dependencies.recordScanHistory(previousResults, finalResults, lastRun, undefined, trigger, metadata)
      else if (!dependencies.saveLastResults) recordScanHistory(previousResults, finalResults, lastRun, HISTORY_FILE, trigger, metadata)
    } catch (error) {
      log('WARNING', `Could not save scan history: ${errorMessage(error)}`)
    }
    stage = 'sending notifications'
    if (!Object.keys(sourceErrors).length) await (dependencies.autoNotifyNew || autoNotifyNew)(config as Config, { previous: previousResults })
    else log('WARNING', `Notifications skipped after partial scan: ${Object.keys(sourceErrors).join(', ')} unavailable`)
    stage = 'syncing Sonarr season monitoring'
    if (!sourceErrors.Sonarr) {
      try { await (dependencies.syncSonarrSeasonMonitoring || syncSonarrSeasonMonitoring)(config as Config, finalResults) }
      catch (error) { log('WARNING', `Could not sync Sonarr season monitoring: ${errorMessage(error)}`) }
    }
    const statusCounts = finalResults.reduce<Record<string, number>>((counts, result) => {
      const status = String(result.status || 'unknown')
      counts[status] = (counts[status] || 0) + 1
      return counts
    }, {})
    const statusDetails = ['upgrade', 'best', 'partial', 'missing', 'uncovered', 'new']
      .filter((status) => statusCounts[status])
      .map((status) => `${statusCounts[status]} ${status}`)
      .join(', ')
    log('INFO', `Scan finished in ${((Date.now() - started) / 1000).toFixed(1)}s — ${finalResults.length} result${finalResults.length === 1 ? '' : 's'}${statusDetails ? ` (${statusDetails})` : ''}`)
  } catch (error) {
    const cancelled = controller.signal.aborted || (error instanceof DOMException && error.name === 'AbortError')
    const message = errorMessage(error)
    const outcome = cancelled ? 'cancelled' : 'failed'
    if (cancelled) {
      log('INFO', `Scan cancelled while ${stage} after ${((Date.now() - started) / 1000).toFixed(1)}s`)
      setState({ ...previousState, running: true, cancelled: true, error: null, message: 'Scan cancelled' })
    } else {
      log('ERROR', `Scan failed while ${stage} after ${((Date.now() - started) / 1000).toFixed(1)}s: ${message}`)
      setState({ ...previousState, running: true, cancelled: false, error: message })
    }
    if (checkpointed) {
      // A checkpoint from this now-aborted run landed on disk earlier - put
      // the last genuinely completed scan's data back so a restart doesn't
      // pick up half-finished results as if they were real. The resume
      // record goes with it: a scan the user cancelled, or one that hit a
      // real error, isn't what "Continue scan" should offer to pick back up.
      try {
        (dependencies.saveLastResults || saveLastResults)(previousState.results, previousState.last_run)
        ;(dependencies.saveScanProgress || saveScanProgress)(null)
      } catch (error) { log('WARNING', `Could not restore checkpointed results after the scan ${outcome}: ${errorMessage(error)}`) }
    }
    if (!dependencies.saveLastResults) {
      try { recordScanHistory(previousState.results, previousState.results, timestamp(), HISTORY_FILE, trigger, { durationSeconds: Math.round((Date.now() - started) / 100) / 10, scannedTitles: 0, outcome, error: cancelled ? 'Cancelled by user' : message }) }
      catch (historyError) { log('WARNING', `Could not save failed scan history: ${errorMessage(historyError)}`) }
    }
  } finally {
    if (activeScanController === controller) activeScanController = null
    setState({ running: false })
  }
}

const DISCORD_EMBED_COLORS: Record<string, number> = {
  upgrade: 0xf1c40f,
  partial: 0xe67e22,
  best: 0x57f287,
  missing: 0xed4245,
  uncovered: 0xed4245,
}

function truncateText(value: string, limit: number): string {
  return value.length > limit ? `${value.slice(0, limit - 1).trimEnd()}…` : value
}

function seasonSuffix(result: JsonObject): string {
  return result.season ? ` (S${String(result.season).padStart(2, '0')})` : ''
}

function bestReleaseInfo(result: JsonObject): { group: string; quality: string; tracker: string; tags: string[] } {
  const releases = (result.releases || []) as JsonObject[]
  const release = releases.find((candidate) => candidate.kind === 'best') || releases[0] || {}
  return {
    group: String(result.best_group || '').trim(),
    quality: String(release.quality || '').trim(),
    tracker: String(release.tracker || '').trim(),
    tags: (Array.isArray(release.tags) ? release.tags : []).map(String).map((tag) => tag.trim()).filter(Boolean),
  }
}

function alternativeSummary(result: JsonObject): string {
  const seen = new Set<string>()
  const parts: string[] = []
  for (const release of (result.releases || []) as JsonObject[]) {
    if (release.kind !== 'alt') continue
    const group = String(release.releaseGroup || '').trim()
    if (!group || seen.has(group.toLowerCase())) continue
    seen.add(group.toLowerCase())
    parts.push(String(release.quality || '').trim() ? `${group} (${String(release.quality).trim()})` : group)
    if (parts.length >= 3) break
  }
  return parts.join(', ')
}

/** Discord webhook payload for one upgrade notification: a short content line plus a rich embed. */
export function discordMessageBody(result: JsonObject): JsonObject {
  const title = truncateText(`${result.title || 'Unknown title'}${seasonSuffix(result)}`, 256)
  const info = bestReleaseInfo(result)
  const details = (Array.isArray(result.change_details) ? result.change_details : []).map(String).filter(Boolean)
  const fields: Array<{ name: string; value: string; inline?: boolean }> = []
  if (details.length) fields.push({ name: 'What changed', value: truncateText(details.join('\n'), 1024) })
  fields.push({ name: 'Have', value: truncateText((result.have || []).map(String).join(', ') || '—', 300), inline: true })
  fields.push({ name: 'Best release', value: truncateText([info.group, info.quality, info.tracker].filter(Boolean).join(' · ') || '—', 300), inline: true })
  const alternatives = alternativeSummary(result)
  if (alternatives) fields.push({ name: 'Alternatives', value: truncateText(alternatives, 512) })
  if (info.tags.length) fields.push({ name: 'Tags', value: truncateText(info.tags.join(', '), 300), inline: true })
  const notes = String(result.notes || '').trim()
  if (notes && notes !== '-') fields.push({ name: 'Notes', value: truncateText(notes, 1024) })
  const embed: JsonObject = {
    title,
    color: DISCORD_EMBED_COLORS[String(result.status || '')] ?? 0x5865f2,
    author: { name: `SeaDex · ${String(result.arr || 'Library')}` },
    fields,
    footer: { text: 'releases.moe' },
    timestamp: new Date().toISOString(),
  }
  if (result.url) embed.url = String(result.url)
  if (result.image) embed.thumbnail = { url: String(result.image) }
  const content = info.group ? `${title} — new best release ${info.group}` : `${title} — upgrade available`
  return { content: truncateText(content, 1900), embeds: [embed] }
}

export async function sendToDiscord(webhook: string, results: JsonObject[], onSent?: (result: JsonObject) => void): Promise<number> {
  const started = Date.now()
  log('INFO', `Discord notification batch started: ${results.length} upgrade${results.length === 1 ? '' : 's'}`)
  let sent = 0
  for (const result of results) {
    try {
      const response = await fetchWithTimeout(webhook, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(discordMessageBody(result)) }, 30_000)
      if (!response.ok) {
        const detail = (await response.text()).slice(0, 160)
        throw new Error(`HTTP ${response.status}${detail ? `: ${detail}` : ''}`)
      }
      sent += 1
      onSent?.(result)
      await sleep(500)
    } catch (error) { log('ERROR', `Discord webhook failed for ${String(result.title || 'Unknown title')}: ${errorMessage(error)}`) }
  }
  log(sent === results.length ? 'INFO' : 'WARNING', `Discord notification batch finished in ${((Date.now() - started) / 1000).toFixed(1)}s: sent ${sent}/${results.length}`)
  return sent
}

export interface NotificationDependencies {
  load?: typeof loadNotified
  save?: typeof saveNotified
  send?: typeof sendToDiscord
  previous?: JsonObject[]
}

export async function autoNotifyNew(config: Config, dependencies: NotificationDependencies = {}): Promise<number> {
  const notified = (dependencies.load || loadNotified)()
  const save = dependencies.save || saveNotified
  const currentByKey = new Map(scanState.results.filter((result) => result.key).map((result) => [String(result.key), result]))
  let notificationStateChanged = false
  for (const key of [...notified]) {
    const current = currentByKey.get(key)
    if (current && current.status !== 'upgrade' && !(current.status === 'partial' && current.upgrade_available)) {
      notified.delete(key)
      notificationStateChanged = true
    }
  }
  if (!config.notify_enabled) {
    if (notificationStateChanged) save(notified)
    log('INFO', 'Discord notifications skipped: disabled in configuration')
    return 0
  }
  if (!config.webhook) {
    if (notificationStateChanged) save(notified)
    log('WARNING', 'Discord notifications skipped: no webhook is configured')
    return 0
  }
  const fresh = applyUserRulesToResults(scanState.results).filter((result) => {
    if (result.excluded) return false
    const excludedParts = new Set((result.excluded_parts || []).map(String))
    const bestParts = [...new Set((result.releases || []).filter((release: JsonObject) => release.kind === 'best').map((release: JsonObject) => String(release.part || '')))]
    const hasIncludedPart = bestParts.length === 0 || bestParts.some((part) => !excludedParts.has(part))
    return hasIncludedPart && (result.status === 'upgrade' || (result.status === 'partial' && result.upgrade_available)) && result.key && !notified.has(result.key)
  })
  if (!fresh.length) {
    if (notificationStateChanged) save(notified)
    log('INFO', 'Discord notifications: no new upgrades to send')
    return 0
  }
  const previous = dependencies.previous || []
  const payload = fresh.map((result) => {
    if (!previous.length) return result
    const details = describeResultChange(matchPreviousResult(previous, result), result)
    return details.length ? { ...result, change_details: details } : result
  })
  const delivered: JsonObject[] = []
  const sent = await (dependencies.send || sendToDiscord)(config.webhook, payload, (result) => delivered.push(result))
  for (const result of delivered) notified.add(result.key)
  if (notificationStateChanged || delivered.length) save(notified)
  return sent
}

interface QbSession { cookie: string }
let qbSession: QbSession | null = null
let qbCache: { data: JsonObject[] | null; timestamp: number } = { data: null, timestamp: 0 }
let qbQueue: Promise<void> = Promise.resolve()

/**
 * Per-torrent budget for qBittorrent to fetch magnet metadata. 15s, then 45s,
 * both proved too tight in practice - DHT/PEX peer discovery for a freshly
 * added magnet routinely takes longer, and a qBittorrent instance managing a
 * very large existing library can itself be slow to pick up and act on a new
 * add. Raised to a full hour so a slow-but-eventually-successful resolution
 * isn't cut off. This is safe to set this high specifically because nothing
 * downstream blocks on it for that whole duration any more - see the
 * lock-scoping comment on qbSelectTorrentFiles and the fast-path response in
 * the /api/download handler.
 */
export const QB_METADATA_TIMEOUT_MS = 60 * 60_000

async function withQbLock<T>(operation: () => Promise<T>): Promise<T> {
  const previous = qbQueue
  let release!: () => void
  qbQueue = new Promise<void>((done) => { release = done })
  await previous
  try { return await operation() } finally { release() }
}

async function qbLogin(base: string, user: string, password: string): Promise<QbSession> {
  const response = await fetchWithTimeout(`${base}/api/v2/auth/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ username: user, password }),
  }, 30_000)
  const text = await response.text()
  if (response.status === 204 || (response.status === 200 && text.trim() === 'Ok.')) {
    return { cookie: (response.headers.get('set-cookie') || '').split(';', 1)[0] }
  }
  throw new Error(`qBittorrent login failed (HTTP ${response.status})`)
}

export async function testIntegration(config: Config, service: string): Promise<string> {
  if (service === 'sonarr' || service === 'radarr') {
    const base = arrApiUrl(config[`${service}_url`])
    const key = String(config[`${service}_key`] || '')
    if (!base || !key) throw new Error(`${service === 'sonarr' ? 'Sonarr' : 'Radarr'} URL and API key are required`)
    const status = await api(`${base}/system/status`, key)
    const name = String(status.appName || status.instanceName || (service === 'sonarr' ? 'Sonarr' : 'Radarr'))
    const version = status.version ? ` ${status.version}` : ''
    return `Connected to ${name}${version}`
  }
  if (service === 'qbittorrent') {
    const base = String(config.qbittorrent_url || '').replace(/\/+$/, '')
    if (!base || !config.qbittorrent_user || !config.qbittorrent_pass) throw new Error('qBittorrent URL, username and password are required')
    await qbLogin(base, config.qbittorrent_user, config.qbittorrent_pass)
    return 'Connected to qBittorrent'
  }
  if (service === 'prowlarr') {
    const base = prowlarrBaseUrl(config)
    if (!base || !config.prowlarr_key) throw new Error('Prowlarr URL and API key are required')
    const status = await api(`${base}/api/v1/system/status`, config.prowlarr_key)
    const indexers = await api(`${base}/api/v1/indexer`, config.prowlarr_key) as JsonObject[]
    return `Connected to Prowlarr${status.version ? ` ${status.version}` : ''} (${indexers.length} indexer${indexers.length === 1 ? '' : 's'})`
  }
  if (service === 'discord') {
    if (!config.webhook) throw new Error('Discord webhook URL is required')
    const response = await fetchWithTimeout(config.webhook, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        embeds: [{
          title: 'Connection test successful',
          description: 'Your SeaDex Companion Discord webhook is configured correctly.',
          color: 0x57f287,
          footer: { text: 'SeaDex Companion' },
          timestamp: new Date().toISOString(),
        }],
      }),
    }, 30_000)
    if (!response.ok) throw new Error(`Discord rejected the test message (HTTP ${response.status})`)
    return 'Test message sent to Discord'
  }
  throw new Error('Unknown integration')
}

export async function listProwlarrIndexers(config: Config): Promise<ProwlarrIndexer[]> {
  const base = prowlarrBaseUrl(config)
  if (!base || !config.prowlarr_key) throw new Error('Prowlarr is not configured (Config tab)')
  const indexers = await api(`${base}/api/v1/indexer`, config.prowlarr_key) as JsonObject[]
  return indexers.map((indexer) => ({ id: Number(indexer.id), name: String(indexer.name || `Indexer ${indexer.id}`), enable: Boolean(indexer.enable) }))
}

/** Raw torrent search against Prowlarr, restricted to the configured indexers when any are selected. */
async function prowlarrSearch(config: Config, query: string): Promise<ProwlarrRelease[]> {
  const base = prowlarrBaseUrl(config)
  if (!base || !config.prowlarr_key) return []
  const params = new URLSearchParams({ query, type: 'search' })
  for (const id of config.prowlarr_indexer_ids || []) params.append('indexerIds', String(id))
  const results = (await api(`${base}/api/v1/search?${params}`, config.prowlarr_key)) as JsonObject[]
  return results.filter((result) => result.protocol === 'torrent') as ProwlarrRelease[]
}

/**
 * SeaDex never publishes an infoHash for a release it lists on a private
 * tracker (see isDownloadable), so those can never be sent to qBittorrent from
 * SeaDex's own data. When Prowlarr is configured, look for the same release
 * group's upload of the same title/season among the trackers Prowlarr can
 * search, so the download can go through a real tracker link (announce +
 * passkey baked in) instead of the DHT-only magnet SeaDex would offer for a
 * public release.
 */
export async function findProwlarrRelease(config: Config, item: JsonObject, release: JsonObject, season: number): Promise<ProwlarrRelease | null> {
  if (!prowlarrBaseUrl(config) || !config.prowlarr_key) return null
  const title = String(item.title || '').trim()
  if (!title) return null
  let results: ProwlarrRelease[]
  try {
    results = await prowlarrSearch(config, title)
  } catch (error) {
    log('WARNING', `Prowlarr search failed for "${title}": ${errorMessage(error)}`)
    return null
  }
  const group = String(release.releaseGroup || '').trim().toLowerCase()
  // A plain substring match would let "Group" match a title tagged "OtherGroup" -
  // require it to appear as its own tag/word (bounded by anything that isn't a
  // letter or digit) instead of anywhere inside a longer name.
  const groupPattern = group ? new RegExp(`(^|[^a-z0-9])${group.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}([^a-z0-9]|$)`, 'i') : null
  // Anime torrent titles almost never carry a season marker unless there's a
  // sequel to disambiguate from - a plain, single-season release ("11 Eyes +
  // OVA (2009) [Tsundere] [10-bit]") has no "S01" anywhere in it, so
  // requiring one for season 1 rejected an otherwise-correct group match.
  // Only start requiring it from season 2 on, where a title collision with
  // an earlier season is the actual risk this check exists to catch.
  const seasonTag = season > 1 ? `s${String(season).padStart(2, '0')}` : null
  // The group tag alone proved far too weak: a generic tag like "Remux" matched
  // an unrelated show's remux from a fuzzy search. The result must actually be
  // this show, unless its info hash is one SeaDex itself lists for the release.
  const squash = (value: string) => value.toLowerCase().replace(/[^a-z0-9]+/g, '')
  const wantedTitle = squash(title)
  const seadexHashes = new Set((Array.isArray(release.info_hashes) ? release.info_hashes : []).map((hash) => String(hash).toLowerCase()))
  const wantedSize = Number(release.size) || 0
  const subsetOfTorrent = Array.isArray(release.selected_files) && release.selected_files.length > 0
  const hashMatches = (result: ProwlarrRelease) => Boolean(result.infoHash) && seadexHashes.has(String(result.infoHash).toLowerCase())
  // Returns why a result was rejected (checked in this order), or null to accept.
  const rejection = (result: ProwlarrRelease): string | null => {
    if (!result.downloadUrl && !result.magnetUrl) return 'no link'
    if (hashMatches(result)) return null
    const name = String(result.title || '').toLowerCase()
    if (wantedTitle && !squash(name).includes(wantedTitle)) return 'title'
    if (!groupPattern || !groupPattern.test(name)) return 'group'
    if (wantedSize > 0 && Number(result.size) > 0) {
      const size = Number(result.size)
      if (subsetOfTorrent ? size < wantedSize * 0.9 : Math.abs(size - wantedSize) > wantedSize * 0.1) return 'size'
    }
    if (seasonTag && !name.includes(seasonTag) && !name.includes(`season ${season}`)) return 'season'
    return null
  }
  const matches = results.filter((result) => rejection(result) === null)
  if (!matches.length) {
    const gib = (bytes: number) => `${(bytes / 1024 ** 3).toFixed(1)}GiB`
    const reasons = new Map<string, number>()
    for (const result of results) reasons.set(rejection(result) || '?', (reasons.get(rejection(result) || '?') || 0) + 1)
    // Results that got past the title check are the interesting near-misses.
    const nearMisses = results.filter((result) => rejection(result) !== 'title' && rejection(result) !== 'no link').slice(0, 3)
      .map((result) => `"${String(result.title).slice(0, 60)}" [${result.indexer}, ${gib(Number(result.size) || 0)}] rejected on ${rejection(result)}`)
    // Falling back to a SeaDex hash after this is silent otherwise, making a
    // dead-magnet timeout look like Prowlarr never ran at all. Log what
    // Prowlarr actually returned and why each result was rejected.
    log('INFO', `Prowlarr: no match for "${title}"${group ? ` [${release.releaseGroup}]` : ''}${seasonTag ? ` (${seasonTag})` : ''} among ${results.length} search result${results.length === 1 ? '' : 's'} (rejected ${[...reasons].map(([reason, count]) => `${reason}=${count}`).join(' ') || 'none'}; SeaDex wants ${wantedSize ? gib(wantedSize) : 'unknown size'}${subsetOfTorrent ? ' or more' : ''})${nearMisses.length ? `; near misses: ${nearMisses.join('; ')}` : ''} - falling back to SeaDex`)
    return null
  }
  matches.sort((left, right) => Number(hashMatches(right)) - Number(hashMatches(left)) || Number(right.seeders || 0) - Number(left.seeders || 0))
  return matches[0]
}

/**
 * qBittorrent's own URL-based add (`urls=<downloadUrl>`) is unreliable for at
 * least some Prowlarr/tracker download links - confirmed by hand: qBittorrent
 * silently did nothing with a link that resolves fine on its own (pasting the
 * same link into qBittorrent's "Add torrent" dialog also did nothing, while
 * the same release's magnet worked immediately), and separately returns
 * "Ok." for /torrents/add regardless. Fetching the .torrent file ourselves
 * and uploading the bytes directly sidesteps whatever qBittorrent's own
 * fetcher trips on - normal redirect-following is fine here (unlike
 * fetchWithTimeout's manual mode, used where a request carries this app's own
 * credentials that shouldn't follow a redirect to somewhere unexpected) since
 * this fetch carries no headers of ours to leak.
 */
/**
 * Some indexers (AnimeZ confirmed by hand) have no raw .torrent file to serve
 * at all - their "download" link is a redirect straight to a magnet: URI.
 * fetch() can follow ordinary http(s) redirects but not a redirect to a
 * non-http scheme, so this case has to be detected explicitly rather than
 * left to throw a confusing raw fetch error. The caller catches this and
 * falls back to adding the magnet directly instead of uploading file bytes.
 */
export class MagnetRedirectError extends Error {
  constructor(public magnet: string) {
    super('The download link redirects to a magnet URI instead of a torrent file')
  }
}

export async function fetchTorrentFile(url: string, timeoutMs = 30_000): Promise<Buffer> {
  let current = url
  for (let redirects = 0; redirects < 5; redirects++) {
    const response = await fetch(current, { signal: AbortSignal.timeout(timeoutMs), redirect: 'manual' })
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location')
      if (!location) throw new Error(`Could not fetch the torrent file (HTTP ${response.status} redirect with no Location header)`)
      if (location.startsWith('magnet:')) throw new MagnetRedirectError(location)
      current = new URL(location, current).toString()
      continue
    }
    if (!response.ok) throw new Error(`Could not fetch the torrent file (HTTP ${response.status})`)
    const bytes = Buffer.from(await response.arrayBuffer())
    if (!bytes.length) throw new Error('The torrent file link returned an empty response')
    return bytes
  }
  throw new Error('Too many redirects while fetching the torrent file')
}

function isTimeoutLikeError(error: unknown): boolean {
  if (!(error instanceof Error)) return false
  const name = (error as { name?: string }).name
  if (name === 'TimeoutError' || name === 'AbortError') return true
  return /abort|timed out|timeout/i.test(error.message)
}

function isConnectPhaseError(error: unknown): boolean {
  const code = (error as { cause?: { code?: string } })?.cause?.code
  return code === 'ECONNREFUSED' || code === 'UND_ERR_CONNECT_TIMEOUT' || code === 'EAI_AGAIN' || code === 'ENOTFOUND'
}

async function qbRequest(config: Config, path: string, init: RequestInit = {}, retry = true, timeout = 30_000): Promise<Response> {
  const base = config.qbittorrent_url.replace(/\/$/, '')
  if (!base) throw new Error('qBittorrent is not configured (Config tab)')
  qbSession ||= await qbLogin(base, config.qbittorrent_user, config.qbittorrent_pass)
  const headers = new Headers(init.headers); if (qbSession.cookie) headers.set('Cookie', qbSession.cookie)
  // A bulk add runs ~20 workers against qBittorrent at once; when its WebUI is
  // busy a connection can be refused or time out before it is even made. Those
  // never reached qBittorrent, so retrying is always safe (even for the add).
  let response: Response | undefined
  for (let attempt = 0; ; attempt++) {
    try {
      response = await fetchWithTimeout(`${base}${path}`, { ...init, headers }, timeout)
      break
    } catch (error) {
      if (attempt >= 3 || !isConnectPhaseError(error)) throw error
      await sleep(1000 * 2 ** attempt)
    }
  }
  if (response.status === 403 && retry) { qbSession = await qbLogin(base, config.qbittorrent_user, config.qbittorrent_pass); return qbRequest(config, path, init, false, timeout) }
  return response
}

function magnetInfoHash(magnet: string): string | null {
  const hash = magnet.match(/(?:[?&]xt=urn:btih:)([0-9a-f]{40})(?:&|$)/i)?.[1]
  return hash ? hash.toLowerCase() : null
}

/**
 * A handful of well-known, widely-used public trackers. A magnet built from
 * just a SeaDex info-hash (magnet:?xt=urn:btih:<hash>) has no announce URLs
 * at all, so qBittorrent can only find peers by crawling DHT/PEX - which can
 * take a long time even for a healthy, well-seeded torrent (confirmed by
 * hand: the identical hash resolves peers immediately when pasted into
 * qBittorrent directly, because a magnet copied from a tracker site embeds
 * its own &tr= trackers). Public releases are near-universally announced to
 * most of these already, so adding them gives qBittorrent an immediate
 * announce target instead of waiting on DHT crawling alone.
 */
const PUBLIC_TRACKERS = [
  'udp://tracker.opentrackr.org:1337/announce',
  'udp://open.stealth.si:80/announce',
  'udp://tracker.torrent.eu.org:451/announce',
  'udp://exodus.desync.com:6969/announce',
  'udp://tracker.tiny-vps.com:6969/announce',
  'udp://open.demonii.com:1337/announce',
]

export function buildMagnet(hash: string, displayName?: string): string {
  const params = [`xt=urn:btih:${hash}`]
  if (displayName) params.push(`dn=${encodeURIComponent(displayName)}`)
  for (const tracker of PUBLIC_TRACKERS) params.push(`tr=${encodeURIComponent(tracker)}`)
  return `magnet:?${params.join('&')}`
}

function normalizedTorrentPath(value: unknown): string {
  return String(value || '').replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+|\/+$/g, '').toLowerCase()
}

async function qbPostWithFallback(config: Config, paths: string[], body: URLSearchParams): Promise<void> {
  let lastError = ''
  for (const [index, path] of paths.entries()) {
    const response = await qbRequest(config, path, {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body,
    })
    const text = await response.text()
    if (response.status === 200) return
    lastError = `HTTP ${response.status}${text ? `: ${text.slice(0, 120)}` : ''}`
    if (index === paths.length - 1 || (response.status !== 404 && response.status !== 405)) break
  }
  throw new Error(`qBittorrent request failed (${lastError})`)
}

async function qbTorrentExists(config: Config, hash: string): Promise<boolean> {
  const response = await qbRequest(config, `/api/v2/torrents/info?hashes=${encodeURIComponent(hash)}`)
  const text = await response.text()
  if (response.status !== 200) throw new Error(`Could not check existing torrents (HTTP ${response.status}: ${text.slice(0, 120)})`)
  let torrents: JsonObject[]
  try { torrents = JSON.parse(text) as JsonObject[] } catch { throw new Error('qBittorrent returned an invalid existing-torrents response') }
  return torrents.some((torrent) => String(torrent.hash || '').toLowerCase() === hash)
}

/**
 * Magnet metadata is exchanged only while the torrent is running. Start it,
 * poll for the file list until the per-torrent metadata budget runs out, then
 * stop it before changing any priorities so the final download contains only
 * the requested cour.
 *
 * Only the brief start/stop/select calls take the qBittorrent lock - the poll
 * loop itself deliberately does not hold it. QB_METADATA_TIMEOUT_MS is now an
 * hour, and holding a global lock for that whole span would freeze every
 * other qBittorrent operation (the progress polling every download card
 * uses, pause/resume, bulk actions, another download's own add) behind this
 * one torrent for up to an hour. The poll's GETs are read-only and safe to
 * interleave with anything else happening concurrently.
 */
async function qbSelectTorrentFiles(config: Config, hash: string, selectedFiles: string[], timeoutMs = QB_METADATA_TIMEOUT_MS): Promise<void> {
  const stateBody = new URLSearchParams({ hashes: hash })
  await withQbLock(() => qbPostWithFallback(config, ['/api/v2/torrents/start', '/api/v2/torrents/resume'], stateBody))
  let files: JsonObject[] | null = null
  const metadataDeadline = Date.now() + timeoutMs
  try {
    // The file list is polled with exponential backoff (100ms → 2s) instead of a
    // fixed 100ms so we stop hammering qBittorrent once the metadata clearly
    // needs more time to arrive, while staying responsive when it does.
    let pollDelay = 100
    while (Date.now() < metadataDeadline) {
      try {
        const response = await qbRequest(config, `/api/v2/torrents/files?hash=${encodeURIComponent(hash)}`, {}, true, Math.max(1_000, Math.min(5_000, metadataDeadline - Date.now())))
        const text = await response.text()
        if (response.status === 200) {
          const parsed = JSON.parse(text) as JsonObject[]
          if (parsed.length) { files = parsed; break }
        } else if (response.status !== 404 && response.status !== 409) {
          throw new Error(`Could not load torrent files (HTTP ${response.status}: ${text.slice(0, 120)})`)
        }
      } catch (error) {
        // A single request that blew its time slice is retried while budget
        // remains (the loop condition stops the polling); anything else is a
        // hard failure that aborts this torrent.
        if (!isTimeoutLikeError(error)) throw error
      }
      await sleep(pollDelay)
      pollDelay = Math.min(pollDelay * 2, 2000)
    }
  } catch (error) {
    try { await withQbLock(() => qbPostWithFallback(config, ['/api/v2/torrents/stop', '/api/v2/torrents/pause'], stateBody)) } catch { /* preserve the metadata error */ }
    throw error
  }
  if (!files) {
    // The metadata never arrived within the budget. Remove the torrent from
    // qBittorrent (preserving files, though normally none exist yet) and
    // report that metadata fetching failed.
    try {
      await withQbLock(() => qbPostWithFallback(config, ['/api/v2/torrents/delete'], new URLSearchParams({ hashes: hash, deleteFiles: 'false' })))
    } catch (removeError) {
      log('WARNING', `Could not remove torrent ${hash} from qBittorrent after the metadata timeout: ${errorMessage(removeError)}`)
    }
    qbCache = { data: null, timestamp: 0 }
    throw new Error(`Metadata fetching failed: qBittorrent did not load the torrent metadata within ${Math.ceil(timeoutMs / 1000)} seconds`)
  }

  const wanted = new Set(selectedFiles.map(normalizedTorrentPath).filter(Boolean))
  const indexedFiles = files.map((file, index) => ({ file, index }))
  let selected = indexedFiles.filter(({ file }) => wanted.has(normalizedTorrentPath(file.name)))
  if (!selected.length) {
    selected = indexedFiles.filter(({ file }) => {
      const path = normalizedTorrentPath(file.name)
      return [...wanted].some((wantedPath) => path.endsWith(`/${wantedPath}`) || wantedPath.endsWith(`/${path}`))
    })
  }
  if (!selected.length) {
    await withQbLock(() => qbPostWithFallback(config, ['/api/v2/torrents/stop', '/api/v2/torrents/pause'], stateBody))
    throw new Error('The selected cour files could not be matched in qBittorrent; the torrent was left stopped')
  }

  const allIds = files.map((file, index) => String(file.index ?? index)).join('|')
  const selectedIds = selected.map(({ file, index }) => String(file.index ?? index)).join('|')
  await withQbLock(async () => {
    await qbPostWithFallback(config, ['/api/v2/torrents/stop', '/api/v2/torrents/pause'], stateBody)
    await qbPostWithFallback(config, ['/api/v2/torrents/filePrio'], new URLSearchParams({ hash, id: allIds, priority: '0' }))
    await qbPostWithFallback(config, ['/api/v2/torrents/filePrio'], new URLSearchParams({ hash, id: selectedIds, priority: '1' }))
    await qbPostWithFallback(config, ['/api/v2/torrents/start', '/api/v2/torrents/resume'], stateBody)
  })
}

export interface QbOwnershipHooks {
  record: (hash: string) => void
  forget: (hash: string) => void
}

async function qbFindByTag(config: Config, tag: string): Promise<string | null> {
  const response = await qbRequest(config, `/api/v2/torrents/info?tag=${encodeURIComponent(tag)}`)
  if (response.status !== 200) return null
  try {
    const torrents = JSON.parse(await response.text()) as JsonObject[]
    return torrents[0] ? (String(torrents[0].hash || '').toLowerCase() || null) : null
  } catch { return null }
}

/**
 * A magnet URI carries its own hash, but a Prowlarr `downloadUrl` is a link to
 * an actual .torrent file - qBittorrent doesn't know its hash until it has
 * fetched and parsed that file, which happens asynchronously after
 * /torrents/add already returned, and plenty of indexers don't report
 * infoHash in their search results either. Worse, /torrents/add returns
 * "Ok." even when the given URL couldn't actually be fetched at all
 * (confirmed by hand: a 200 "added" response for a link that produced no
 * torrent whatsoever) - so diffing the target category's torrent list before
 * and after isn't reliable either, since anything else landing in that same
 * (often busy, shared with Sonarr's own downloads) category in that window
 * gets mistaken for this one. Tagging this specific add with a one-off marker
 * and polling for a torrent carrying it is unambiguous regardless of what
 * else is happening in the category; a hash never appearing within budget
 * means the add genuinely did nothing despite qBittorrent's "Ok."
 */
async function qbResolveAddedHash(config: Config, tag: string, timeoutMs = 8_000): Promise<string | null> {
  const deadline = Date.now() + timeoutMs
  let pollDelay = 200
  while (Date.now() < deadline) {
    const hash = await qbFindByTag(config, tag)
    if (hash) return hash
    await sleep(pollDelay)
    pollDelay = Math.min(pollDelay * 2, 2000)
  }
  return null
}

/**
 * Even when the hash is already known upfront (Prowlarr reported infoHash, or
 * it came straight from a magnet), /torrents/add's "Ok." still doesn't mean
 * qBittorrent actually turned the given URL into a real torrent - the same
 * silent-failure risk qbResolveAddedHash exists for applies here too, just
 * with the hash known in advance instead of discovered after. Confirm it
 * actually exists before trusting the add.
 */
async function qbWaitForTorrentToExist(config: Config, hash: string, timeoutMs = 8_000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs
  let pollDelay = 200
  while (Date.now() < deadline) {
    if (await qbTorrentExists(config, hash)) return true
    await sleep(pollDelay)
    pollDelay = Math.min(pollDelay * 2, 2000)
  }
  return false
}

/** Resolves to the torrent's info hash - the caller's own knownHash/magnet if available, otherwise whatever qbResolveAddedHash discovers after the add (see its comment). Throws if the add can't be confirmed to have actually happened. */
export async function qbAddTorrent(config: Config, magnet: string, category?: string, selectedFiles: string[] = [], timeoutMs = QB_METADATA_TIMEOUT_MS, ownership?: QbOwnershipHooks, knownHash?: string, torrentFile?: Buffer): Promise<string | null> {
  // `magnet` is also used as a plain https download URL for a Prowlarr-sourced
  // release, which magnetInfoHash() can't parse a hash out of - the caller
  // passes the hash it already has (from Prowlarr's search result) instead.
  let hash = (knownHash || magnetInfoHash(magnet) || '').toLowerCase() || null
  if (selectedFiles.length && !hash) throw new Error('Cannot select torrent files without a v1 info hash')
  const resolveTag = hash ? null : `seadex-resolve-${randomBytes(4).toString('hex')}`
  const tags = resolveTag ? `seadex,${resolveTag}` : 'seadex'
  // Only the duplicate-check-then-add is under the lock (brief - this is what
  // actually needs to be atomic, to stop two concurrent adds of the same hash
  // both passing the check). The metadata wait that can follow does not hold
  // it - see qbSelectTorrentFiles.
  await withQbLock(async () => {
    if (hash && await qbTorrentExists(config, hash)) throw new Error('Torrent already exists in qBittorrent and was not marked as app-owned')
    // A caller that already fetched the actual .torrent file bytes (see
    // fetchTorrentFile's comment on why) uploads them directly instead of
    // asking qBittorrent to fetch the URL itself.
    let body: BodyInit
    let headers: Record<string, string> | undefined
    if (torrentFile) {
      const form = new FormData()
      // TS's DOM lib types BlobPart against ArrayBufferView<ArrayBuffer> specifically,
      // which a Node Buffer's broader ArrayBufferLike doesn't satisfy on paper -
      // it's a valid BlobPart at runtime regardless.
      form.set('torrents', new Blob([torrentFile as unknown as ArrayBuffer]), 'release.torrent')
      form.set('tags', tags)
      if (category) form.set('category', category)
      if (selectedFiles.length) { form.set('paused', 'true'); form.set('stopped', 'true') }
      body = form
    } else {
      const params = new URLSearchParams({ urls: magnet, tags }); if (category) params.set('category', category)
      if (selectedFiles.length) { params.set('paused', 'true'); params.set('stopped', 'true') }
      body = params
      headers = { 'Content-Type': 'application/x-www-form-urlencoded' }
    }
    const response = await qbRequest(config, '/api/v2/torrents/add', { method: 'POST', headers, body })
    const text = await response.text()
    let accepted = response.status === 200 && text.includes('Ok')
    if (!accepted && response.status === 200) {
      try { const data = JSON.parse(text); accepted = data.success_count > 0 || Boolean(data.added_torrent_ids?.length) } catch { /* handled below */ }
    }
    if (!accepted) throw new Error(`qBittorrent rejected the torrent (HTTP ${response.status}: ${text.slice(0, 120)})`)
  })
  if (!hash) {
    hash = await qbResolveAddedHash(config, resolveTag!)
    if (!hash) throw new Error('qBittorrent reported the torrent as added, but it never actually appeared - the source link may be invalid, expired, or unreachable')
  } else if (!selectedFiles.length && !await qbWaitForTorrentToExist(config, hash)) {
    // A file-selecting download's own metadata wait below already verifies
    // existence (more thoroughly, over a much longer budget) - only a full
    // download with nothing after this point needs its own quick check, or a
    // dead link would otherwise be reported as a successful "Download added"
    // with nothing to show for it.
    throw new Error('qBittorrent reported the torrent as added, but it never actually appeared - the source link may be invalid, expired, or unreachable')
  }
  try {
    if (hash) ownership?.record(hash)
    if (selectedFiles.length) await qbSelectTorrentFiles(config, hash!, selectedFiles, timeoutMs)
  } catch (error) {
    if (!hash) throw error
    try {
      await withQbLock(() => qbPostWithFallback(config, ['/api/v2/torrents/delete'], new URLSearchParams({ hashes: hash, deleteFiles: 'false' })))
      ownership?.forget(hash)
    } catch (cleanupError) {
      throw new Error(`${errorMessage(error)}; cleanup failed and the torrent may remain in qBittorrent: ${errorMessage(cleanupError)}`)
    }
    throw error
  }
  qbCache = { data: null, timestamp: 0 }
  return hash
}

export interface QbBulkAddEntry {
  hash: string
  label: string
  category?: string
  selectedFiles?: string[]
  timeoutMs?: number
  /** Optional better source than SeaDex's bare hash (e.g. a Prowlarr match); null/undefined falls back to the hash. */
  resolve?: () => Promise<QbResolvedSource | null>
  /** Called after a successful add with the real hash and where it came from. */
  onAdded?: (hash: string | null, source: string) => void
}

export interface QbResolvedSource {
  magnet: string
  torrentFile?: Buffer
  knownHash?: string
  source: string
}

export interface QbBulkAddFailure {
  hash: string
  label: string
  error: string
}

export interface QbBulkAddOutcome {
  added: string[]
  failures: QbBulkAddFailure[]
}

export interface QbBulkAddOptions {
  /**
   * Invoked once per torrent as soon as it settles (added or failed), so the
   * caller can surface per-torrent progress (green/red rows) in real time
   * instead of waiting for the whole batch to finish. `error` is null when the
   * torrent was added successfully.
   */
  onSettle?: (hash: string, error: string | null) => void
  ownership?: QbOwnershipHooks
  concurrency?: number
}

const BULK_ADD_CONCURRENCY = 20
// A file-scoped bulk add parks its worker until qBittorrent has the magnet
// metadata. With the single-download 60 minute budget, 20 dead magnets held all
// 20 workers for an hour and the batch looked like it had stopped adding.
// Failed ones can simply be bulk-downloaded again later.
const BULK_METADATA_TIMEOUT_MS = 10 * 60_000

/**
 * Adds every torrent individually and swallows per-torrent errors so a single
 * failure (for example a metadata timeout) never prevents the remaining
 * torrents from being added. Failures are returned so the caller can report
 * them to the user.
 */
export async function qbBulkAddTorrents(config: Config, entries: QbBulkAddEntry[], options: QbBulkAddOptions = {}): Promise<QbBulkAddOutcome> {
  const { onSettle, ownership, concurrency = BULK_ADD_CONCURRENCY } = options
  // Adds run in parallel: a torrent waiting on metadata (up to the long
  // per-torrent budget) used to block every torrent queued behind it, so one
  // dead magnet stalled a ~1,700-torrent batch for an hour at a time. Only the
  // brief add step holds the qBittorrent lock, so this is safe.
  const outcomes: Array<{ error: string | null }> = new Array(entries.length)
  let next = 0
  const worker = async () => {
    while (next < entries.length) {
      const index = next++
      const entry = entries[index]
      const started = Date.now()
      let error: string | null = null
      try {
        let resolved: QbResolvedSource | null = null
        if (entry.resolve) {
          try { resolved = await entry.resolve() } catch (caught) { log('WARNING', `Bulk source lookup failed for ${entry.label}, using SeaDex: ${errorMessage(caught)}`) }
        }
        // Same as a single download: a display name plus real trackers (a bare
        // hash magnet shows up as the raw hash and relies on DHT alone).
        const addedHash = resolved
          ? await qbAddTorrent(config, resolved.magnet, entry.category, entry.selectedFiles || [], entry.timeoutMs ?? BULK_METADATA_TIMEOUT_MS, ownership, resolved.knownHash, resolved.torrentFile)
          : await qbAddTorrent(config, buildMagnet(entry.hash, entry.label.split(' / ')[0]), entry.category, entry.selectedFiles || [], entry.timeoutMs ?? BULK_METADATA_TIMEOUT_MS, ownership, entry.hash)
        entry.onAdded?.(addedHash, resolved ? resolved.source : 'SeaDex')
        log('INFO', `Bulk torrent added for ${entry.label} in ${((Date.now() - started) / 1000).toFixed(1)}s (hash: ${entry.hash.slice(0, 8)}…; category: ${entry.category || '-'}; files: ${entry.selectedFiles?.length ? `${entry.selectedFiles.length} selected` : 'all'})`)
      } catch (caught) {
        error = errorMessage(caught)
        log('ERROR', `Bulk download failed for ${entry.label} (${entry.hash}): ${error}`)
      }
      outcomes[index] = { error }
      onSettle?.(entry.hash, error)
    }
  }
  await Promise.all(Array.from({ length: Math.max(1, Math.min(concurrency, entries.length)) }, worker))
  const added: string[] = []
  const failures: QbBulkAddFailure[] = []
  entries.forEach((entry, index) => {
    const { error } = outcomes[index]
    if (error === null) added.push(entry.hash)
    else failures.push({ hash: entry.hash, label: entry.label, error })
  })
  return { added, failures }
}

// ---------------------------------------------------------------------------
// Bulk download batch status
//
// Live per-torrent state of the in-flight bulk download batch, so the UI can
// poll it and color each title as soon as its own torrent settles instead of
// only once every torrent in the batch has been processed.
// ---------------------------------------------------------------------------
export interface BulkBatchFailure {
  hash: string
  label: string
  error: string
}

export interface BulkDownloadBatchStatus {
  finished: boolean
  pending: string[]
  added: string[]
  failures: BulkBatchFailure[]
}

const bulkBatch: BulkDownloadBatchStatus = { finished: true, pending: [], added: [], failures: [] }

export function resetBulkDownloadBatch(hashes: string[]): BulkDownloadBatchStatus {
  const normalized = new Set(hashes.map((hash) => hash.toLowerCase()).filter((hash) => /^[0-9a-f]{40}$/.test(hash)))
  bulkBatch.finished = false
  bulkBatch.pending = [...normalized]
  bulkBatch.added = []
  bulkBatch.failures = []
  return bulkDownloadBatchStatus()
}

export function settleBulkDownloadBatch(hash: string, label: string, error: string | null): void {
  const normalized = hash.toLowerCase()
  const pendingIndex = bulkBatch.pending.indexOf(normalized)
  if (pendingIndex !== -1) bulkBatch.pending.splice(pendingIndex, 1)
  if (error) {
    if (!bulkBatch.failures.some((failure) => failure.hash === normalized)) bulkBatch.failures.push({ hash: normalized, label, error })
  } else if (!bulkBatch.added.includes(normalized)) {
    bulkBatch.added.push(normalized)
  }
}

export function finishBulkDownloadBatch(): BulkDownloadBatchStatus {
  bulkBatch.finished = true
  bulkBatch.pending = []
  return bulkDownloadBatchStatus()
}

export function bulkDownloadBatchStatus(): BulkDownloadBatchStatus {
  return { finished: bulkBatch.finished, pending: [...bulkBatch.pending], added: [...bulkBatch.added], failures: [...bulkBatch.failures] }
}

export async function qbGetTorrents(config: Config, hashes?: string[]): Promise<JsonObject[]> {
  return withQbLock(async () => {
    let torrents = qbCache.data
    if (!torrents || Date.now() - qbCache.timestamp >= 2000) {
      const response = await qbRequest(config, '/api/v2/torrents/info')
      const text = await response.text()
      if (response.status !== 200) throw new Error(`qBittorrent error (HTTP ${response.status}: ${text.slice(0, 120)})`)
      const parsed = JSON.parse(text) as JsonObject[]
      torrents = parsed; qbCache = { data: parsed, timestamp: Date.now() }
    }
    const available = torrents || []
    if (!hashes) return available
    const wanted = new Set(hashes.map((hash) => hash.toLowerCase()))
    return available.filter((torrent) => wanted.has(String(torrent.hash || '').toLowerCase()))
  })
}

export type QbTorrentAction = 'pause' | 'resume' | 'remove'

export async function qbControlTorrents(
  config: Config,
  hashes: string[],
  action: QbTorrentAction,
  deleteFiles = false,
): Promise<void> {
  const validHashes = [...new Set(hashes.map((hash) => hash.toLowerCase()).filter((hash) => /^[0-9a-f]{40}$/.test(hash)))]
  if (!validHashes.length) throw new Error('No valid torrent hashes provided')

  return withQbLock(async () => {
    const body = new URLSearchParams({ hashes: validHashes.join('|') })
    let paths: string[]
    if (action === 'pause') paths = ['/api/v2/torrents/stop', '/api/v2/torrents/pause']
    else if (action === 'resume') paths = ['/api/v2/torrents/start', '/api/v2/torrents/resume']
    else {
      paths = ['/api/v2/torrents/delete']
      body.set('deleteFiles', String(deleteFiles))
    }

    let lastError = ''
    for (let index = 0; index < paths.length; index++) {
      const response = await qbRequest(config, paths[index], {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body,
      })
      const text = await response.text()
      if (response.status === 200) {
        qbCache = { data: null, timestamp: 0 }
        return
      }
      lastError = `HTTP ${response.status}${text ? `: ${text.slice(0, 120)}` : ''}`
      if (index === paths.length - 1 || (response.status !== 404 && response.status !== 405)) break
    }
    throw new Error(`qBittorrent rejected the ${action} request (${lastError})`)
  })
}

// ---------------------------------------------------------------------------
// Ownership ledger
//
// Tracks the info hashes of torrents that SeaDex Companion itself added to
// qBittorrent, so bulk cancellation can only ever cancel/remove torrents the
// app created — never torrents the user added manually.
// ---------------------------------------------------------------------------
function normalizeInfoHash(value: unknown): string | null {
  const hash = String(value || '').toLowerCase()
  return /^[0-9a-f]{40}$/.test(hash) ? hash : null
}

const ownedTorrents = loadStringSet(OWNED_TORRENTS_FILE, 'Could not read torrent ownership ledger', normalizeInfoHash)

function persistOwnedTorrents(values: Set<string>): void {
  writeJsonAtomic(OWNED_TORRENTS_FILE, [...values].sort())
}

export function saveOwnedTorrents(): void {
  persistOwnedTorrents(ownedTorrents)
}

function replaceOwnedTorrents(values: Set<string>): void {
  ownedTorrents.clear()
  for (const hash of values) ownedTorrents.add(hash)
}

export function recordOwnedTorrents(hashes: string[]): void {
  const next = new Set(ownedTorrents)
  for (const hash of hashes) {
    const normalized = normalizeInfoHash(hash)
    if (normalized) next.add(normalized)
  }
  if (next.size === ownedTorrents.size) return
  persistOwnedTorrents(next)
  replaceOwnedTorrents(next)
}

export function forgetOwnedTorrents(hashes: string[]): void {
  const next = new Set(ownedTorrents)
  for (const hash of hashes) {
    const normalized = normalizeInfoHash(hash)
    if (normalized) next.delete(normalized)
  }
  if (next.size === ownedTorrents.size) return
  persistOwnedTorrents(next)
  replaceOwnedTorrents(next)
}

export function ownedTorrentsSnapshot(): string[] {
  return [...ownedTorrents].sort()
}

// ---------------------------------------------------------------------------
// Per-download source record
//
// Progress tracking (and bulk cancellation) both match a release to a
// qBittorrent torrent by SeaDex's own info_hashes - fine for a public-tracker
// magnet where that hash IS the real one, but a Prowlarr-sourced download
// almost always has a *different* hash (a different tracker's own upload of
// the same content), so SeaDex's hash never matches anything in qBittorrent
// and the download silently never shows progress even though it's running
// fine. This records the real hash actually used, plus a human label for
// where it came from, per (library key, release index) - so progress lookups
// can fall back to it, and the UI can say "via AnimeZ" instead of nothing.
// ---------------------------------------------------------------------------
export const DOWNLOAD_SOURCES_FILE = join(DATA_DIR, 'download_sources.json')

export interface DownloadSource {
  hash: string | null
  source: string
}

function loadDownloadSources(): Record<string, DownloadSource> {
  return readJson<Record<string, DownloadSource>>(DOWNLOAD_SOURCES_FILE, {})
}

export function recordDownloadSource(progressKey: string, source: DownloadSource): void {
  const all = loadDownloadSources()
  all[progressKey] = source
  writeJsonAtomic(DOWNLOAD_SOURCES_FILE, all)
}

export function getDownloadSource(progressKey: string): DownloadSource | null {
  return loadDownloadSources()[progressKey] || null
}

export function forgetDownloadSource(progressKey: string): void {
  const all = loadDownloadSources()
  if (!(progressKey in all)) return
  delete all[progressKey]
  writeJsonAtomic(DOWNLOAD_SOURCES_FILE, all)
}

export function normalizeQbStates(states: string[]): string {
  if (!states.length) return 'unknown'
  if (states.some((state) => ['error', 'unknown'].includes(state))) return 'error'
  const downloading = new Set(['downloading', 'forcedDL', 'metaDL', 'queuedDL', 'stalledDL', 'checkingDL', 'allocating', 'checkingResumeData'])
  const uploading = new Set(['uploading', 'forcedUP', 'queuedUP', 'stalledUP'])
  const paused = new Set(['pausedDL', 'pausedUP', 'stoppedDL', 'stoppedUP'])
  if (states.every((state) => uploading.has(state))) return 'complete'
  if (states.some((state) => downloading.has(state))) return 'downloading'
  if (states.every((state) => paused.has(state))) return 'paused'
  return 'unknown'
}

export interface BulkDownloadTarget {
  key: string
  release: number
  arr: string
  part: string
  hashes: string[]
  selectedFiles?: string[]
}

export function bulkDownloadTargets(results?: JsonObject[]): BulkDownloadTarget[] {
  const targets: BulkDownloadTarget[] = []
  const candidates = results === undefined ? applyUserRulesToResults(resultsForRequest()) : results
  for (const result of candidates) {
    if ((result.status !== 'upgrade' && !(result.status === 'partial' && result.upgrade_available)) || !result.key) continue
    if (result.excluded) continue
    const excludedParts = new Set((result.excluded_parts || []).map(String))
    for (const [releaseIndex, release] of (result.releases || []).entries()) {
      if (release.kind !== 'best' || !release.downloadable) continue
      // Results saved before this flag existed have no is_best; only skip
      // releases SeaDex explicitly did not flag as best.
      if (release.is_best === false) continue
      if (excludedParts.has(String(release.part || ''))) continue
      const hashes = [...new Set<string>(
        (release.info_hashes || [])
          .map((hash: unknown) => String(hash).toLowerCase())
          .filter((hash: string) => /^[0-9a-f]{40}$/.test(hash)),
      )]
    if (hashes.length) targets.push({
      key: String(result.key), release: releaseIndex, arr: String(result.arr || ''), part: String(release.part || ''), hashes,
      ...(release.selected_files?.length ? { selectedFiles: [...release.selected_files] } : {}),
    })
    }
  }
  return targets
}

export interface BulkCancelInfo {
  key: string
  release: number
  title: string
  season: number | null
  part: string
  releaseGroup: string
  tracker: string
  size: number
}

export interface ResultReleaseIndex {
  byHash: Map<string, BulkCancelInfo>
  byTarget: Map<string, Set<string>>
}

/**
 * Indexes every valid info hash in the current scan results so a qBittorrent
 * torrent can be mapped back to the release that created it. `byTarget` also
 * lets bulk cancellation resolve a (key, release) selection to its hashes.
 */
export function indexResultReleases(results: JsonObject[] = resultsForRequest()): ResultReleaseIndex {
  const byHash = new Map<string, BulkCancelInfo>()
  const byTarget = new Map<string, Set<string>>()
  for (const result of results) {
    if (!result.key) continue
    const key = String(result.key)
    const season = result.season == null ? null : Number(result.season)
    for (const [releaseIndex, release] of (result.releases || []).entries()) {
      const targetKey = `${key}\0${releaseIndex}`
      const info: BulkCancelInfo = {
        key,
        release: releaseIndex,
        title: String(result.title || ''),
        season,
        part: String(release.part || ''),
        releaseGroup: String(release.releaseGroup || ''),
        tracker: String(release.tracker || ''),
        size: Number(release.size || 0),
      }
      for (const raw of (release.info_hashes || [])) {
        const hash = String(raw).toLowerCase()
        if (!/^[0-9a-f]{40}$/.test(hash)) continue
        byHash.set(hash, info)
        if (!byTarget.has(targetKey)) byTarget.set(targetKey, new Set())
        byTarget.get(targetKey)!.add(hash)
      }
    }
  }
  return { byHash, byTarget }
}

export function resultsForRequest(): JsonObject[] {
  return scanState.results.length ? scanState.results : (loadLastResults()?.results || [])
}

/**
 * Aggregate library coverage by show (not per-season) for a simple public
 * counter: how many shows in the library SeaDex actually tracks, and how
 * many of those the library currently owns at best quality. A show counts
 * as 'best' only when every one of its tracked (non-missing, non-'new')
 * season results is 'best' - one lagging season keeps the whole show out
 * of the numerator, matching what an 'upgrade available' badge would say.
 */
export function seadexStats(): { tracked: number; best: number } {
  const byShow = new Map<string, JsonObject[]>()
  for (const result of resultsForRequest()) {
    if (result.status === 'new') continue // not in the library
    if (result.arr === 'Radarr') continue // movies - the public counter is anime series only
    const key = String(result.group_id ?? result.anilist_id ?? result.title ?? result.key)
    const list = byShow.get(key)
    if (list) list.push(result)
    else byShow.set(key, [result])
  }
  let tracked = 0
  let best = 0
  for (const seasons of byShow.values()) {
    const isTracked = seasons.some((season) => season.status !== 'missing')
    if (!isTracked) continue
    tracked++
    if (seasons.every((season) => season.status === 'best')) best++
  }
  return { tracked, best }
}

// ---------------------------------------------------------------------------
// SeaDex titles that are not in the Sonarr/Radarr library
//
// SeaDex only knows AniList ids, while Sonarr adds by TVDB id and Radarr by
// TMDB id, so the Fribb anime-lists mapping bridges them. Titles come from
// AniList. These show up as status 'new' and are added to Sonarr/Radarr (with
// no automatic search) only when the user actually downloads one.
// ---------------------------------------------------------------------------
export const ANIME_IDS_FILE = join(DATA_DIR, 'anime_ids.json')
export const CATALOG_META_FILE = join(DATA_DIR, 'catalog_meta.json')
const ANIME_IDS_URL = 'https://raw.githubusercontent.com/Fribb/anime-lists/master/anime-list-full.json'
const ANIME_IDS_MAX_AGE_MS = 7 * 24 * 60 * 60_000

export interface AnimeIds { type: string; tvdb: number | null; tmdbMovie: number | null; tvdbSeason: number | null }
export interface CatalogMeta { title: string; cover: string | null; banner: string | null }

export function parseAnimeIds(list: JsonObject[]): Map<number, AnimeIds> {
  const map = new Map<number, AnimeIds>()
  for (const entry of list) {
    const alid = Number(entry.anilist_id)
    if (!alid) continue
    const movie = entry.themoviedb_id?.movie
    const tvdbSeason = entry.season?.tvdb
    map.set(alid, {
      type: String(entry.type || ''),
      tvdb: Number(entry.tvdb_id) || null,
      tmdbMovie: Number(Array.isArray(movie) ? movie[0] : movie) || null,
      tvdbSeason: Number.isInteger(tvdbSeason) ? tvdbSeason : null,
    })
  }
  return map
}

async function downloadAnimeIdList(): Promise<JsonObject[]> {
  // Plain fetch (redirects followed): a public file, and no credentials of ours are sent.
  const response = await fetch(ANIME_IDS_URL, { signal: AbortSignal.timeout(120_000) })
  if (!response.ok) throw new Error(`HTTP ${response.status}`)
  return await response.json() as JsonObject[]
}

export async function loadAnimeIds(download: () => Promise<JsonObject[]> = downloadAnimeIdList): Promise<Map<number, AnimeIds>> {
  const cached = readJson<{ fetchedAt?: number; entries?: Array<[number, AnimeIds]> }>(ANIME_IDS_FILE, {})
  const fresh = Boolean(cached.fetchedAt && cached.entries?.length && Date.now() - cached.fetchedAt < ANIME_IDS_MAX_AGE_MS)
  if (!fresh) {
    try {
      const map = parseAnimeIds(await download())
      writeJsonAtomic(ANIME_IDS_FILE, { fetchedAt: Date.now(), entries: [...map] })
      return map
    } catch (error) {
      log('WARNING', `Could not refresh the AniList→TVDB/TMDB id mapping${cached.entries?.length ? ', using the saved copy' : ''}: ${errorMessage(error)}`)
    }
  }
  return new Map(cached.entries || [])
}

export async function loadCatalogMeta(ids: number[], search: (query: string, variables: JsonObject) => Promise<JsonObject[]> = alSearch): Promise<Map<number, CatalogMeta>> {
  const stored = readJson<Record<string, CatalogMeta>>(CATALOG_META_FILE, {})
  const missing = ids.filter((id) => !stored[id])
  const query = 'query($ids:[Int]){Page(perPage:50){media(id_in:$ids,type:ANIME){id title{romaji english} coverImage{large extraLarge} bannerImage}}}'
  let changed = false
  for (let index = 0; index < missing.length; index += 50) {
    try {
      for (const media of await search(query, { ids: missing.slice(index, index + 50) })) {
        const title = media.title?.english || media.title?.romaji
        if (!title) continue
        stored[String(media.id)] = { title: String(title), cover: media.coverImage?.extraLarge || media.coverImage?.large || null, banner: media.bannerImage || null }
        changed = true
      }
    } catch (error) {
      // AniList outages are common; the rest keep a placeholder title and are retried next scan.
      log('WARNING', `Could not load AniList titles for SeaDex-only entries: ${errorMessage(error)}`)
      break
    }
  }
  if (changed) writeJsonAtomic(CATALOG_META_FILE, stored)
  return new Map(Object.entries(stored).map(([id, meta]) => [Number(id), meta]))
}

export function catalogRowsForUnownedEntries(
  config: Config | JsonObject, best: Map<number, JsonObject>, ownedAnilistIds: Set<number>,
  library: { tvdb: Set<number>; tmdb: Set<number> }, ids: Map<number, AnimeIds>, meta: Map<number, CatalogMeta>,
): { rows: JsonObject[]; noIds: number; noArr: number } {
  const rows: JsonObject[] = []
  let noIds = 0
  let noArr = 0
  const sonarrOn = Boolean(config.sonarr_url && config.sonarr_key)
  const radarrOn = Boolean(config.radarr_url && config.radarr_key)
  for (const [alid, source] of best) {
    if (ownedAnilistIds.has(alid)) continue
    const mapped = ids.get(alid)
    if (!mapped) { noIds += 1; continue }
    const asMovie = mapped.type === 'MOVIE' && Boolean(mapped.tmdbMovie)
    const arr = asMovie ? 'Radarr' : 'Sonarr'
    if (arr === 'Radarr' ? !mapped.tmdbMovie : !mapped.tvdb) { noIds += 1; continue }
    if (arr === 'Radarr' ? !radarrOn : !sonarrOn) { noArr += 1; continue }
    // Already in the library under an id the AniList matching missed - not a new title.
    if (arr === 'Radarr' ? library.tmdb.has(mapped.tmdbMovie!) : library.tvdb.has(mapped.tvdb!)) continue
    const season = arr === 'Radarr' ? 0 : (mapped.tvdbSeason ?? 1)
    const slot = seadexSlot(source, season)
    if (!slot) continue
    const [selected, alternatives] = pickBest(slot.candidates as ReleaseCandidate[], null)
    if (!selected) continue
    const releases = orderedPartReleases(selected, alternatives).map(([kind, release]) => releaseDict(kind, release, null, source.url))
    const bestGroup = String(selected.releaseGroup || '')
    const info = meta.get(alid)
    rows.push({
      key: `${arr}:${alid}:${season}:${bestGroup}`, group_id: alid, arr, title: info?.title || `AniList #${alid}`, season, have: [],
      mapping_override: false, have_by_part: {}, owned_by_part: {}, precise_part_ownership: false, local_size_by_part: {},
      local_size: 0, url: source.url, urls: [{ label: 'releases.moe', url: source.url }], notes: source.notes || '-', notes_by_part: { '': source.notes || '-' },
      image: info?.cover || null, banner: info?.banner || null, anilist_id: alid, anilist_ids: [alid], arr_url: null, unavailable_parts: [],
      status: 'new', in_library: false, tvdb_id: mapped.tvdb, tmdb_id: mapped.tmdbMovie,
      best_group: bestGroup, best_size: selected.size || 0, releases,
    })
  }
  return { rows, noIds, noArr }
}

async function catalogRowsForScan(config: Config | JsonObject, best: Map<number, JsonObject>, allResults: JsonObject[], items: JsonObject[]): Promise<JsonObject[]> {
  const owned = new Set<number>()
  for (const result of allResults) {
    if (result.anilist_id) owned.add(Number(result.anilist_id))
    for (const id of result.anilist_ids || []) owned.add(Number(id))
  }
  const library = {
    tvdb: new Set<number>(items.filter((item) => item.tvdb_id).map((item) => Number(item.tvdb_id))),
    tmdb: new Set<number>(items.filter((item) => item.tmdb_id).map((item) => Number(item.tmdb_id))),
  }
  const ids = await loadAnimeIds()
  if (!ids.size) { log('WARNING', 'Skipping SeaDex titles that are not in your library: no AniList→TVDB/TMDB id mapping available'); return [] }
  const unowned = [...best.keys()].filter((alid) => !owned.has(alid) && ids.has(alid))
  const meta = await loadCatalogMeta(unowned)
  const { rows, noIds, noArr } = catalogRowsForUnownedEntries(config, best, owned, library, ids, meta)
  log('INFO', `SeaDex titles not in your library: ${rows.length} listed${noIds ? `, ${noIds} skipped (no TVDB/TMDB id known)` : ''}${noArr ? `, ${noArr} skipped (Sonarr/Radarr not configured)` : ''}`)
  return rows
}

const arrAddDefaultsCache = new Map<string, { rootFolderPath: string; qualityProfileId: number; languageProfileId?: number }>()

/** Root folder and quality profile most of the existing library already uses. */
async function arrAddDefaults(config: Config | JsonObject, arr: 'Sonarr' | 'Radarr'): Promise<{ rootFolderPath: string; qualityProfileId: number; languageProfileId?: number }> {
  const cacheKey = `${arr}:${arrApiUrl(config[`${arr.toLowerCase()}_url`])}`
  const cached = arrAddDefaultsCache.get(cacheKey)
  if (cached) return cached
  const base = arrApiUrl(config[`${arr.toLowerCase()}_url`])
  const key = String(config[`${arr.toLowerCase()}_key`] || '')
  const [roots, existing, profiles] = await Promise.all([
    api(`${base}/rootfolder`, key), api(`${base}/${arr === 'Sonarr' ? 'series' : 'movie'}`, key), api(`${base}/qualityprofile`, key),
  ]) as [JsonObject[], JsonObject[], JsonObject[]]
  const rootCounts = new Map<string, number>()
  const profileCounts = new Map<number, number>()
  for (const item of existing) {
    const path = String(item.path || '').toLowerCase()
    const root = roots.find((candidate) => path.startsWith(String(candidate.path || '').toLowerCase()))
    if (root) rootCounts.set(String(root.path), (rootCounts.get(String(root.path)) || 0) + 1)
    if (item.qualityProfileId) profileCounts.set(Number(item.qualityProfileId), (profileCounts.get(Number(item.qualityProfileId)) || 0) + 1)
  }
  const top = <T>(counts: Map<T, number>) => [...counts].sort((left, right) => right[1] - left[1])[0]?.[0]
  const rootFolderPath = top(rootCounts) || String(roots[0]?.path || '')
  const qualityProfileId = top(profileCounts) || Number(profiles[0]?.id || 0)
  if (!rootFolderPath || !qualityProfileId) throw new Error(`${arr} has no root folder or quality profile to add new titles to`)
  const languageProfileId = existing.find((item) => item.languageProfileId)?.languageProfileId
  const defaults = { rootFolderPath, qualityProfileId, ...(languageProfileId ? { languageProfileId: Number(languageProfileId) } : {}) }
  arrAddDefaultsCache.set(cacheKey, defaults)
  return defaults
}

/**
 * Makes sure a 'new' (not in library) title exists in Sonarr/Radarr before its
 * torrent is sent to qBittorrent, so the finished download can be imported.
 * Nothing is searched for automatically - the only download is the SeaDex one.
 */
export async function ensureInLibrary(config: Config | JsonObject, result: JsonObject): Promise<'existing' | 'added' | 'not-needed'> {
  if (result.status !== 'new') return 'not-needed'
  const arr = result.arr === 'Radarr' ? 'Radarr' : 'Sonarr'
  const base = arrApiUrl(config[`${arr.toLowerCase()}_url`])
  const key = String(config[`${arr.toLowerCase()}_key`] || '')
  if (!base || !key) throw new Error(`${arr} is not configured, so "${result.title}" cannot be added to it`)
  if (arr === 'Sonarr') {
    const tvdbId = Number(result.tvdb_id)
    if (!tvdbId) throw new Error(`No TVDB id is known for "${result.title}", so it cannot be added to Sonarr`)
    const already = await api(`${base}/series?tvdbId=${tvdbId}`, key) as JsonObject[]
    if (already.length) return 'existing'
    const lookup = (await api(`${base}/series/lookup?term=${encodeURIComponent(`tvdb:${tvdbId}`)}`, key) as JsonObject[])[0]
    if (!lookup) throw new Error(`Sonarr could not find TVDB id ${tvdbId} ("${result.title}")`)
    const defaults = await arrAddDefaults(config, 'Sonarr')
    await api(`${base}/series`, key, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...lookup, ...defaults, monitored: true, seasonFolder: true, seriesType: 'anime', addOptions: { monitor: 'all', searchForMissingEpisodes: false, searchForCutoffUnmetEpisodes: false } }),
    })
    log('INFO', `Added "${lookup.title || result.title}" to Sonarr (TVDB ${tvdbId}) - no automatic search`)
    return 'added'
  }
  const tmdbId = Number(result.tmdb_id)
  if (!tmdbId) throw new Error(`No TMDB id is known for "${result.title}", so it cannot be added to Radarr`)
  const already = await api(`${base}/movie?tmdbId=${tmdbId}`, key) as JsonObject[]
  if (already.length) return 'existing'
  const lookup = await api(`${base}/movie/lookup/tmdb?tmdbId=${tmdbId}`, key) as JsonObject
  if (!lookup?.tmdbId) throw new Error(`Radarr could not find TMDB id ${tmdbId} ("${result.title}")`)
  const defaults = await arrAddDefaults(config, 'Radarr')
  await api(`${base}/movie`, key, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ...lookup, ...defaults, monitored: true, minimumAvailability: 'released', addOptions: { monitor: 'movieOnly', searchForMovie: false } }),
  })
  log('INFO', `Added "${lookup.title || result.title}" to Radarr (TMDB ${tmdbId}) - no automatic search`)
  return 'added'
}

export function resetRuntimeForTests(): void {
  Object.assign(scanState, { running: false, progress: 0, total: 0, message: 'Idle', results: [], error: null, last_run: null, cancelled: false, trigger: null, source_errors: {} })
  qbSession = null; qbCache = { data: null, timestamp: 0 }; qbQueue = Promise.resolve(); ownedTorrents.clear()
  bulkBatch.finished = true; bulkBatch.pending = []; bulkBatch.added = []; bulkBatch.failures = []
  autocheckState.next = null; autocheckState.signature = ''; autocheckState.pending = false
}
