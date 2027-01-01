export const protocols = ['http', 'tcp', 'udp', 'icmp', 'dns', 'arp', 'mqtt', 'modbus'] as const
export type Protocol = (typeof protocols)[number]
export const ports: Partial<Record<Protocol, number>> = {
  http: 80,
  tcp: 80,
  udp: 9000,
  dns: 53,
  mqtt: 1883,
  modbus: 502,
}

export interface PacketSpec {
  index: number
  time?: number
  src?: string
  dst?: string
  src_mac?: string
  dst_mac?: string
  ttl?: number
  sport?: number
  dport?: number
  flags?: string
  seq?: number
  ack?: number
  window?: number
  icmp_type?: number
  icmp_code?: number
  payload_hex?: string
}

export type HttpExchange = Pick<
  Scenario,
  | 'method'
  | 'url'
  | 'request_headers'
  | 'request_body'
  | 'response_status'
  | 'response_headers'
  | 'response_body'
>
export interface Scenario {
  protocol: Protocol
  client_ip: string
  server_ip: string
  client_mac: string
  server_mac: string
  client_port: number | null
  server_port: number | null
  ttl: number
  vlan: number | null
  vlan_priority: number
  seed: number | null
  start_time: number | null
  capture_profile: 'fixed' | 'lan'
  rtt_ms: number
  server_delay_ms: number
  interval: number
  window: number
  mss: number
  tcp_timestamp: boolean
  tcp_clock?: 'capture' | 'legacy_index'
  separate_fin_acks: boolean
  tcp_mode: 'full' | 'handshake' | 'rst'
  client_isn: number | null
  server_isn: number | null
  method: string
  url: string
  host: string
  request_headers: string
  response_headers: string
  request_body: string
  response_body: string
  http_mode: 'pair' | 'request' | 'response'
  request_hex: string | null
  response_hex: string | null
  response_status: number
  auto_content_length: boolean
  exchanges: HttpExchange[]
  http_pipelining: boolean
  icmp_type: number | null
  icmp_code: number
  reply: boolean
  dns_name: string
  dns_answer: string
  mqtt_client_id: string
  modbus_unit: number
  modbus_register: number
  modbus_value: number
  overrides: PacketSpec[]
}

export const defaults: Scenario = {
  protocol: 'http',
  client_ip: '192.168.1.100',
  server_ip: '203.0.113.10',
  client_mac: '00:0c:29:aa:bb:cc',
  server_mac: '00:0c:29:dd:ee:ff',
  client_port: null,
  server_port: null,
  ttl: 64,
  vlan: null,
  vlan_priority: 0,
  seed: null,
  start_time: null,
  capture_profile: 'lan',
  rtt_ms: 2,
  server_delay_ms: 5,
  interval: 0.1,
  window: 8192,
  mss: 1460,
  tcp_timestamp: false,
  separate_fin_acks: false,
  tcp_mode: 'full',
  client_isn: null,
  server_isn: null,
  method: 'GET',
  url: '/',
  host: '',
  request_headers: '',
  response_headers: '',
  request_body: '',
  response_body: 'hello',
  http_mode: 'pair',
  request_hex: null,
  response_hex: null,
  response_status: 200,
  auto_content_length: true,
  exchanges: [],
  http_pipelining: false,
  icmp_type: null,
  icmp_code: 0,
  reply: true,
  dns_name: 'example.test',
  dns_answer: '203.0.113.10',
  mqtt_client_id: 'txt2pcap',
  modbus_unit: 1,
  modbus_register: 0,
  modbus_value: 42,
  overrides: [],
}

export const captureProfiles = { lan: '局域网模拟', fixed: '固定间隔' }

export function scenarioWithDefaults(...sources: (Partial<Scenario> | undefined)[]): Scenario {
  const spec = { ...defaults }
  for (const source of sources) {
    if (!source) continue
    // Old saved sessions and projects can explicitly request an interval of zero.
    if (source.interval != null && source.capture_profile == null) spec.capture_profile = 'fixed'
    if (source.protocol && source.protocol !== spec.protocol) {
      spec.request_hex = null
      spec.response_hex = null
      spec.http_mode = 'pair'
    }
    if (source.request_body != null && source.request_hex == null) spec.request_hex = null
    if (source.response_body != null && source.response_hex == null) spec.response_hex = null
    Object.assign(spec, source)
    if (spec.request_hex != null) spec.request_body = ''
    if (spec.response_hex != null) spec.response_body = ''
  }
  // A fresh edit always follows the visible packet times, including imported drafts.
  spec.tcp_clock = 'capture'
  return spec
}

export interface Project {
  id: string
  name: string
  description: string
  tags: string[]
  defaults: Partial<Scenario>
  created_at: string
  updated_at: string
}

export interface Template {
  id: string
  project_id: string | null
  builtin: boolean
  name: string
  category: string
  description: string
  difficulty: string
  version: string
  parameters: string[]
  rule: string
  expected_packets: number
  expected_protocol: string
  expected_result: string
  lesson: string
  scenario: Scenario
}

export type CheckState = 'passed' | 'warning' | 'failed' | 'skipped'
export interface Packet {
  index: number
  time: number
  timestamp_ns?: string
  relative_time: number
  src: string
  dst: string
  sport: number | null
  dport: number | null
  direction: 'c2s' | 's2c'
  protocol: string
  flags: string
  seq: number | null
  ack: number | null
  length: number
  payload_length: number
  hex: string
  ascii: string
  layers: Record<string, Record<string, unknown>>
  status: CheckState
}

export interface Check {
  status: CheckState
  packet: number | null
  field: string
  expected: unknown
  actual: unknown
  message: string
  suggestion: string
}
export interface Tshark {
  available: boolean
  version?: string | null
  [key: string]: unknown
}
export interface CaptureSummary {
  source: 'synthetic' | 'unknown'
  profile: Scenario['capture_profile'] | null
  link_type: 'Ethernet' | 'NULL' | 'LOOP' | null
  duration_ms: number | null
  interval_us: { min: number; median: number; max: number } | null
  ipv4_packets: number
  ipv4_id_unique: number
  tcp_mss: number[]
  short_ethernet_frames: number
  over_mtu_packets: number
  notes: string[]
}
export interface Report {
  sensitive_categories?: string[]
  format?: 'pcap' | 'pcapng'
  wire_status?: 'passed' | 'failed'
  semantic_status?: 'passed' | 'failed' | 'partial'
  status: CheckState
  passed: boolean
  counts: Record<CheckState, number>
  packet_count: number
  checks: Check[]
  tshark: Tshark
  capture_summary?: CaptureSummary
  scope_warnings?: string[]
  external_mismatches?: Array<{ packet: number; field: string; expected: unknown; actual: unknown }>
}
export interface Preview {
  preview_id?: string
  scenario: Scenario
  packets: Packet[]
  packet_count: number
  report: Report
}
export const statusNames = {
  queued: '等待中',
  running: '运行中',
  paused: '已暂停',
  cancelling: '取消中',
  cancelled: '已取消',
  success: '已完成',
  partial: '部分完成',
  failed: '失败',
  warning: '警告',
  passed: '通过',
  skipped: '未检查',
}
export const kindNames = { generate: '生成', validate: '验证', batch: '批量' }
export interface Task {
  id: string
  capture_sha256?: string | null
  project_id: string
  template_id: string | null
  kind: keyof typeof kindNames
  status: 'queued' | 'running' | 'paused' | 'cancelling' | 'cancelled' | 'success' | 'partial' | 'failed'
  validation_status?: CheckState
  wire_status?: Report['wire_status'] | null
  semantic_status?: Report['semantic_status'] | null
  sensitive_categories?: string[]
  name: string
  filename: string | null
  protocol: string
  started_at: string
  finished_at: string | null
  downloads: Record<string, string>
  artifacts?: Record<string, { filename: string }>
  random_seed: number | null
  error_code: string | null
  error_message: string | null
  packet_count: number
  engine_version: string
  scapy_version: string
}
export interface TaskDetail extends Task {
  stage?: string
  compact?: boolean
  input_snapshot: Partial<Scenario> & { source_sha256?: string }
  logs: { time: string; message: string }[]
  report: Report | null
  packets: Packet[]
}

export function valueText(value: unknown): string {
  if (value == null || value === '') return '—'
  return typeof value === 'object' ? JSON.stringify(value) : String(value)
}

export function dateTime(value?: string | null) {
  if (!value) return '—'
  return new Date(value).toLocaleString('sv-SE', { hour12: false })
}
