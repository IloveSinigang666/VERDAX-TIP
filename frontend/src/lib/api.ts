// Typed API client for the TIP backend.

const BASE = '/api/v1'

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(BASE + path, {
    headers: { 'Content-Type': 'application/json', ...init?.headers },
    ...init,
  })
  if (!res.ok) {
    let msg = `${res.status} ${res.statusText}`
    try {
      const body = await res.json()
      if (body?.error) msg = body.error
    } catch { /* ignore */ }
    throw new Error(msg)
  }
  return res.json() as Promise<T>
}

export const api = {
  get: <T>(path: string) => request<T>(path),
  post: <T>(path: string, body?: unknown) =>
    request<T>(path, { method: 'POST', body: body ? JSON.stringify(body) : undefined }),
  patch: <T>(path: string, body: unknown) =>
    request<T>(path, { method: 'PATCH', body: JSON.stringify(body) }),
  put: <T>(path: string, body: unknown) =>
    request<T>(path, { method: 'PUT', body: JSON.stringify(body) }),
  del: <T>(path: string) => request<T>(path, { method: 'DELETE' }),
  geoEvents: () => api.get<{ events: GeoEvent[] }>('/stats/geo/recent?limit=150'),
}

// ---------------------------------------------------------------------------
// shared types
// ---------------------------------------------------------------------------

export interface Paged<T> { items: T[]; total: number; limit?: number; offset?: number }

export interface Overview {
  indicators: number
  indicators_24h: number
  threat_actors: number
  malware: number
  campaigns: number
  attack_patterns: number
  vulnerabilities: number
  kev_count: number
  relationships: number
  indicators_by_type: { label: string; count: number }[]
  indicators_by_source: { label: string; count: number }[]
  vulns_by_severity: { label: string; count: number }[]
  last_syncs: { feed_id: string; id: number; started_at: string; status: string; error?: string }[]
}

export interface Indicator {
  stix_id: string
  ioc_type: string
  value: string
  pattern?: string
  name?: string
  description?: string
  indicator_types: string[]
  labels: string[]
  tlp: string
  confidence: number
  valid_from?: string
  source_feed: string
  modified: string
}

export interface Vulnerability {
  cve_id: string
  description?: string
  published?: string
  last_modified?: string
  cvss_score?: number
  cvss_vector?: string
  cvss_version?: string
  severity?: string
  cwes: string[]
  epss_score?: number
  epss_percentile?: number
  epss_updated_at?: string
  kev: boolean
  kev_date_added?: string
  kev_ransomware: boolean
}

export interface Actor {
  stix_id: string
  stix_type: string
  name: string
  aliases: string[]
  description?: string
  actor_types: string[]
  motivations: string[]
  goals: string[]
  source_feed: string
  modified: string
}

export interface Malware {
  stix_id: string
  name: string
  aliases: string[]
  description?: string
  is_family: boolean
  malware_types: string[]
  platforms: string[]
  source_feed: string
  modified: string
}

export interface Campaign {
  stix_id: string
  name: string
  aliases: string[]
  description?: string
  first_seen?: string
  last_seen?: string
  source_feed: string
  modified: string
}

export interface Technique {
  stix_id: string
  external_id: string
  name: string
  description?: string
  tactic: string[]
  platforms: string[]
  domains: string[]
  is_subtechnique: boolean
  parent_id?: string
  sub_count: number
  modified: string
}

export interface Relation {
  stix_id: string
  relationship_type: string
  direction: 'outgoing' | 'incoming'
  other_id: string
  other_type: string
  other_name: string
}

export interface EntityDetail {
  stix: Record<string, unknown>
  id: string
  type: string
  name: string
  description?: string
  relations: Relation[]
}

export interface SearchHit {
  type: string
  id: string
  title: string
  subtitle?: string
}

export interface GraphNode { id: string; type: string; name: string }
export interface GraphEdge { stix_id: string; type: string; source: string; target: string }

export interface FeedRun {
  id: number
  feed_id?: string
  started_at: string
  finished_at?: string
  status: string
  trigger: string
  stats?: Record<string, unknown>
  error?: string
}

export interface Feed {
  id: string
  name: string
  description: string
  enabled: boolean
  interval_minutes: number
  config: Record<string, unknown>
  cursor: Record<string, unknown>
  updated_at: string
  last_run?: FeedRun
}

export interface Investigation {
  id: number
  title: string
  description?: string
  status: string
  created_at: string
  updated_at: string
  item_count?: number
}

export interface GeoCountry {
  code: string
  name: string
  origins: number
  targeted: number
}

export interface GeoStats {
  countries: GeoCountry[]
  generated_at: string
}

export interface GeoEvent {
  stix_id: string
  value: string
  ioc_type: string
  origin_code: string
  target_code: string
  timestamp: string
}

export interface InvestigationItem {
  id: number
  investigation_id: number
  stix_id: string
  object_type: string
  object_name: string
  note?: string
  added_at: string
}

export interface Report {
  id: number
  title: string
  investigation_id?: number
  format: string
  created_at: string
  content: string
}
