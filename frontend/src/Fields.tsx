import { useState, type ComponentProps } from 'react'
import { captureProfiles, defaults, ports, type Scenario, type HttpExchange } from './model'
import { editBody, updateRequestLine, updateStatus, utf8Size } from './builderHttp'
import { Tabs } from './ui'

type FieldProps = Omit<ComponentProps<'input'>, 'onChange' | 'value' | 'type'> & { label: string }
export function TextField({
  label,
  value,
  change,
  ...props
}: FieldProps & { value: string; change: (v: string) => void }) {
  return (
    <label className="field">
      {label}
      <input {...props} value={value} onChange={(e) => change(e.target.value)} spellCheck={false} />
    </label>
  )
}
export function NumberField({
  label,
  value,
  change,
  ...props
}: FieldProps & { value: number | null; change: (v: number | null) => void }) {
  return (
    <label className="field">
      {label}
      <input
        {...props}
        type="number"
        value={value ?? ''}
        onChange={(e) => change(e.target.value === '' ? null : e.target.valueAsNumber)}
      />
    </label>
  )
}
export function CheckBox({
  label,
  value,
  change,
}: {
  label: string
  value: boolean
  change: (v: boolean) => void
}) {
  return (
    <label className="check-row">
      <input type="checkbox" checked={value} onChange={(e) => change(e.target.checked)} />
      {label}
    </label>
  )
}

interface FieldSet {
  spec: Scenario
  update: (next: Partial<Scenario>) => void
}
export function NetworkFields({ spec: s, update, project = false }: FieldSet & { project?: boolean }) {
  const ipv6 = s.client_ip.includes(':')
  const portsVisible = project || ports[s.protocol]
  function changeTiming(capture_profile: Scenario['capture_profile']) {
    // A cleared or invalid value must not block validation once its input is hidden.
    const change: Partial<Scenario> = { capture_profile }
    if (s.interval == null || s.interval < 0 || s.interval >= 2 ** 32) change.interval = defaults.interval
    if (s.rtt_ms == null || s.rtt_ms < 0.01 || s.rtt_ms > 60000) change.rtt_ms = defaults.rtt_ms
    if (s.server_delay_ms == null || s.server_delay_ms < 0 || s.server_delay_ms > 60000)
      change.server_delay_ms = defaults.server_delay_ms
    update(change)
  }
  return (
    <div className="form-grid">
      <TextField
        label="客户端 IP"
        value={s.client_ip}
        change={(client_ip) => update({ client_ip })}
        required
      />
      <TextField
        label="服务端 IP"
        value={s.server_ip}
        change={(server_ip) => update({ server_ip })}
        required
      />
      {portsVisible && (
        <>
          <NumberField
            label="源端口"
            min={1}
            max={65535}
            placeholder="自动"
            value={s.client_port}
            change={(client_port) => update({ client_port })}
          />
          <NumberField
            label="目标端口"
            min={1}
            max={65535}
            placeholder={project ? '按协议设置' : String(ports[s.protocol])}
            value={s.server_port}
            change={(server_port) => update({ server_port })}
          />
        </>
      )}
      <TextField
        label="客户端 MAC"
        value={s.client_mac}
        change={(client_mac) => update({ client_mac })}
        required
      />
      <TextField
        label="服务端 MAC"
        value={s.server_mac}
        change={(server_mac) => update({ server_mac })}
        required
      />
      <NumberField
        label="VLAN（可选）"
        min={0}
        max={4094}
        placeholder="未设置"
        value={s.vlan}
        change={(vlan) => update({ vlan })}
      />
      {(s.protocol !== 'arp' || project) && (
        <NumberField
          label={ipv6 ? 'Hop Limit' : 'TTL'}
          min={1}
          max={255}
          value={s.ttl}
          change={(ttl) => update({ ttl: ttl! })}
          required
        />
      )}
      {s.vlan !== null && (
        <NumberField
          label="VLAN 优先级"
          min={0}
          max={7}
          value={s.vlan_priority}
          change={(vlan_priority) => update({ vlan_priority: vlan_priority! })}
          required
        />
      )}
      <div className="row full">
        <span className="muted">示例地址</span>
        <button
          type="button"
          className="btn small"
          onClick={() =>
            update({ client_ip: defaults.client_ip, server_ip: defaults.server_ip, icmp_type: null })
          }
        >
          IPv4
        </button>
        {(project || s.protocol !== 'arp') && (
          <button
            type="button"
            className="btn small"
            onClick={() => update({ client_ip: '2001:db8::1', server_ip: '2001:db8::10', icmp_type: null })}
          >
            IPv6
          </button>
        )}
      </div>
      <div className="row full">
        <span>抓包时序</span>
        <div className="segments" role="group" aria-label="抓包时序">
          {(['lan', 'fixed'] as const).map((profile) => (
            <button
              type="button"
              key={profile}
              aria-pressed={s.capture_profile === profile}
              onClick={() => changeTiming(profile)}
            >
              {captureProfiles[profile]}
            </button>
          ))}
        </div>
      </div>
      {s.capture_profile === 'lan' ? (
        <>
          <NumberField
            label="往返时间 RTT（毫秒）"
            min={0.01}
            max={60000}
            step="any"
            value={s.rtt_ms}
            change={(rtt_ms) => update({ capture_profile: 'lan', rtt_ms: rtt_ms! })}
            required
          />
          <NumberField
            label="服务端处理（毫秒）"
            min={0}
            max={60000}
            step="any"
            value={s.server_delay_ms}
            change={(server_delay_ms) =>
              update({ capture_profile: 'lan', server_delay_ms: server_delay_ms! })
            }
            required
          />
          <small className="full muted">模拟客户端看到的包间隔。服务端处理时间仅用于应用层应答。</small>
        </>
      ) : (
        <NumberField
          label="包间隔（秒）"
          min={0}
          step="any"
          value={s.interval}
          change={(interval) => update({ capture_profile: 'fixed', interval: interval! })}
          required
        />
      )}
    </div>
  )
}

function TcpFields({ spec: s, update }: FieldSet) {
  return (
    <div className="form-grid">
      {s.protocol === 'tcp' && (
        <label className="field full">
          连接方式
          <select
            value={s.tcp_mode}
            onChange={(e) =>
              update({ tcp_mode: e.target.value as Scenario['tcp_mode'], separate_fin_acks: false })
            }
          >
            <option value="full">完整会话</option>
            <option value="handshake">仅三次握手</option>
            <option value="rst">连接重置 RST</option>
          </select>
        </label>
      )}
      <NumberField
        label="Window"
        min={0}
        max={65535}
        value={s.window}
        change={(window) => update({ window: window! })}
        required
      />
      <NumberField
        label="MSS"
        min={1}
        max={65535}
        value={s.mss}
        change={(mss) => update({ mss: mss! })}
        required
      />
      <NumberField
        label="客户端初始 Seq"
        placeholder="自动"
        min={0}
        max={4294967295}
        value={s.client_isn}
        change={(client_isn) => update({ client_isn })}
      />
      <NumberField
        label="服务端初始 Seq"
        placeholder="自动"
        min={0}
        max={4294967295}
        value={s.server_isn}
        change={(server_isn) => update({ server_isn })}
      />
      <div className="full">
        <CheckBox
          label="TCP 时间戳选项"
          value={s.tcp_timestamp}
          change={(tcp_timestamp) => update({ tcp_timestamp })}
        />
      </div>
      {s.tcp_mode === 'full' && (
        <div className="full">
          <CheckBox
            label="独立确认响应和 FIN（四次挥手）"
            value={s.separate_fin_acks}
            change={(separate_fin_acks) => update({ separate_fin_acks })}
          />
          <small className="muted">单独发送 ACK 确认末次响应和首个 FIN，便于观察连接关闭过程。</small>
        </div>
      )}
    </div>
  )
}

function Body({ label, value, change }: { label: string; value: string; change: (text: string) => void }) {
  return (
    <label className="field">
      {label}
      <textarea
        className="mono"
        value={value}
        spellCheck={false}
        onChange={(e) => change(editBody(value, e.target.value))}
        rows={4}
      />
      <small>UTF-8 · {utf8Size(value)} 字节</small>
    </label>
  )
}
function HttpFields({ spec: s, update, response }: FieldSet & { response: boolean }) {
  const headers = response ? s.response_headers : s.request_headers
  const setHeaders = (value: string) =>
    update(response ? { response_headers: value } : { request_headers: value })
  const type = response ? '响应' : '请求'
  const choices = [
    'Content-Type',
    'Content-Length',
    ...(response ? ['Set-Cookie', 'Server'] : ['Cookie', 'Authorization', 'User-Agent']),
    'Transfer-Encoding',
  ]
  return (
    <div className="stack">
      {response ? (
        <NumberField
          label="响应状态码"
          min={100}
          max={599}
          value={s.response_status}
          change={(status) => update(updateStatus(s, status))}
          required
        />
      ) : (
        <>
          <div className="form-grid">
            <TextField
              label="请求方法"
              list="methods"
              value={s.method}
              change={(method) => update(updateRequestLine(s, { method }))}
              required
            />
            <datalist id="methods">
              {['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].map((name) => (
                <option key={name} value={name} />
              ))}
            </datalist>
            <TextField
              label="URL"
              value={s.url}
              change={(url) => update(updateRequestLine(s, { url }))}
              required
            />
          </div>
          <TextField
            label="Host"
            value={s.host}
            change={(host) => update({ host })}
            placeholder="默认使用服务端地址和端口"
          />
        </>
      )}
      <label className="field">
        {type}头
        <textarea
          className="mono"
          spellCheck={false}
          value={headers}
          rows={5}
          placeholder="Content-Type: application/json"
          onChange={(e) => setHeaders(e.target.value)}
        />
        <small>每行填写一个字段。已填写的首行和 Host 优先。</small>
      </label>
      <select
        aria-label="添加常用头部"
        value=""
        onChange={(event) => {
          const field = event.target.value
          if (field === 'Content-Length') update({ auto_content_length: false })
          setHeaders(headers.trimEnd() + (headers.trim() ? '\n' : '') + field + ': ')
        }}
      >
        <option value="" disabled>
          添加常用头部…
        </option>
        {choices.map((name) => (
          <option key={name} disabled={name === 'Content-Length' && s.exchanges.length > 0}>
            {name}
          </option>
        ))}
      </select>
      {s.exchanges.length ? (
        <small className="muted">多轮会话自动计算请求和响应的 Content-Length。</small>
      ) : (
        <CheckBox
          label="自动计算请求和响应的 Content-Length"
          value={s.auto_content_length}
          change={(auto_content_length) => update({ auto_content_length })}
        />
      )}
      <Body
        label={type + '体'}
        value={response ? s.response_body : s.request_body}
        change={(value) => update(response ? { response_body: value } : { request_body: value })}
      />
    </div>
  )
}

function DataBody({ spec, update, response }: FieldSet & { response: boolean }) {
  const label = response ? '响应载荷' : '请求载荷'
  const hex = response ? spec.response_hex : spec.request_hex
  const body = response ? spec.response_body : spec.request_body
  const change = (text: string, bytes: string | null) =>
    update(
      response ? { response_body: text, response_hex: bytes } : { request_body: text, request_hex: bytes },
    )
  const [error, setError] = useState('')
  function toggle() {
    if (hex == null) {
      const bytes = Array.from(new TextEncoder().encode(body), (n) => n.toString(16).padStart(2, '0')).join(
        ' ',
      )
      change('', bytes)
      setError('')
      return
    }
    try {
      if (
        hex
          .trim()
          .split(/\s+/)
          .some((s) => s.length % 2 || /[^a-f0-9]/i.test(s))
      )
        throw Error()
      const bytes = Uint8Array.from(hex.match(/[a-fA-F0-9]{2}/g) ?? [], (value) => parseInt(value, 16))
      const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)
      change(text, null)
      setError('')
    } catch {
      setError('无法无损转换为 UTF-8，请继续用 HEX 编辑。')
    }
  }
  return (
    <div>
      {hex == null ? (
        <Body label={label} value={body} change={(value) => change(value, null)} />
      ) : (
        <label className="field">
          {label} HEX
          <textarea
            className="mono"
            aria-label={label + ' HEX'}
            value={hex}
            rows={4}
            spellCheck={false}
            onChange={(e) => {
              setError('')
              change('', e.target.value)
            }}
          />
          <small>成对的十六进制字节，可用空格分隔。</small>
        </label>
      )}
      <button type="button" className="link" onClick={toggle}>
        {label}转为{hex == null ? ' HEX' : ' UTF-8'}
      </button>
      {error && hex != null && <p role="alert">{error}</p>}
    </div>
  )
}

function OtherFields({ spec: s, update }: FieldSet) {
  const protocol = s.protocol
  const ipv6 = s.client_ip.includes(':')
  return (
    <div className="stack">
      {protocol === 'icmp' && (
        <div className="form-grid">
          <NumberField
            label="ICMP Type"
            min={0}
            max={255}
            placeholder={ipv6 ? '128' : '8'}
            value={s.icmp_type}
            change={(icmp_type) => update({ icmp_type })}
          />
          <NumberField
            label="ICMP Code"
            min={0}
            max={255}
            value={s.icmp_code}
            change={(icmp_code) => update({ icmp_code: icmp_code! })}
            required
          />
        </div>
      )}
      {protocol === 'dns' && (
        <>
          <TextField
            label="查询域名"
            value={s.dns_name}
            change={(dns_name) => update({ dns_name })}
            required
          />
          <TextField
            label="应答地址（A / AAAA）"
            value={s.dns_answer}
            change={(dns_answer) => update({ dns_answer })}
            required
          />
        </>
      )}
      {protocol === 'mqtt' && (
        <TextField
          label="MQTT 客户端 ID"
          value={s.mqtt_client_id}
          change={(mqtt_client_id) => update({ mqtt_client_id })}
          required
        />
      )}
      {protocol === 'modbus' && (
        <>
          <NumberField
            label="单元标识"
            min={0}
            max={255}
            value={s.modbus_unit}
            change={(modbus_unit) => update({ modbus_unit: modbus_unit! })}
            required
          />
          <NumberField
            label="寄存器地址"
            min={0}
            max={65535}
            value={s.modbus_register}
            change={(modbus_register) => update({ modbus_register: modbus_register! })}
            required
          />
          <NumberField
            label="返回值"
            min={0}
            max={65535}
            value={s.modbus_value}
            change={(modbus_value) => update({ modbus_value: modbus_value! })}
            required
          />
        </>
      )}
      {['udp', 'icmp', 'arp', 'dns'].includes(protocol) && (
        <CheckBox
          label={protocol === 'icmp' ? '为回显请求生成应答' : '生成应答'}
          value={s.reply}
          change={(reply) => update({ reply })}
        />
      )}
      {protocol === 'icmp' && (
        <Body label="请求载荷" value={s.request_body} change={(request_body) => update({ request_body })} />
      )}
      {(protocol === 'tcp' || protocol === 'udp') && <DataBody spec={s} update={update} response={false} />}
      {(protocol === 'tcp' || (protocol === 'udp' && s.reply)) && (
        <DataBody spec={s} update={update} response />
      )}
    </div>
  )
}

function Exchanges({ spec, update }: FieldSet) {
  const rounds = spec.exchanges || []
  const [requested, setSelected] = useState(0)
  const selected = Math.min(requested, Math.max(0, rounds.length - 1))
  const current = rounds[selected]
  function change(fields: Partial<HttpExchange>) {
    update({ exchanges: rounds.map((round, i) => (i === selected ? { ...round, ...fields } : round)) })
  }
  function add() {
    const round = {
      method: 'GET',
      url: '/page-' + (rounds.length + 2),
      request_headers: '',
      request_body: '',
      response_status: 200,
      response_headers: '',
      response_body: 'OK',
    }
    setSelected(rounds.length)
    update({ exchanges: [...rounds, round], auto_content_length: true })
  }
  return (
    <div className="stack">
      <p className="muted">首轮在「请求」和「响应」中编辑。附加轮次复用当前 TCP 连接，自动计算消息长度。</p>
      <button type="button" className="btn" disabled={rounds.length >= 31} onClick={add}>
        添加一轮请求与响应
      </button>
      {current && (
        <>
          <CheckBox
            label="HTTP 流水线（先发送所有请求，再依次响应）"
            value={spec.http_pipelining}
            change={(http_pipelining) => update({ http_pipelining })}
          />
          <label className="field">
            编辑轮次
            <select value={selected} onChange={(e) => setSelected(Number(e.target.value))}>
              {rounds.map((round, i) => (
                <option key={i} value={i}>
                  第 {i + 2} 轮 · {round.method} {round.url}
                </option>
              ))}
            </select>
          </label>
          <div className="extra-pair">
            <TextField label="请求方法" value={current.method} change={(method) => change({ method })} />
            <TextField label="URL" value={current.url} change={(url) => change({ url })} />
          </div>
          <label className="field">
            请求头
            <textarea
              value={current.request_headers}
              onChange={(e) => change({ request_headers: e.target.value })}
            />
          </label>
          <Body
            label="请求体"
            value={current.request_body}
            change={(request_body) => change({ request_body })}
          />
          <NumberField
            label="响应状态码"
            value={current.response_status}
            min={200}
            max={599}
            change={(response_status) => change({ response_status: response_status! })}
          />
          <label className="field">
            响应头
            <textarea
              value={current.response_headers}
              onChange={(e) => change({ response_headers: e.target.value })}
            />
          </label>
          <Body
            label="响应体"
            value={current.response_body}
            change={(response_body) => change({ response_body })}
          />
          <button
            type="button"
            className="btn danger"
            onClick={() => {
              update({
                exchanges: rounds.filter((_, i) => i !== selected),
                http_pipelining: rounds.length > 1 && spec.http_pipelining,
              })
              setSelected(Math.max(0, selected - 1))
            }}
          >
            移除此轮
          </button>
        </>
      )}
    </div>
  )
}

export function ScenarioEditor({ spec, update }: FieldSet) {
  const [active, setActive] = useState('网络')
  const tabs = ['网络']
  if (spec.protocol === 'http') {
    if (spec.http_mode !== 'response') tabs.push('请求')
    if (spec.http_mode !== 'request') tabs.push('响应')
  } else if (spec.protocol !== 'tcp') tabs.push(spec.protocol.toUpperCase())
  else if (spec.tcp_mode === 'full') tabs.push('载荷')
  if (['http', 'tcp', 'mqtt', 'modbus'].includes(spec.protocol)) tabs.push('TCP')
  if (spec.protocol === 'http' && spec.http_mode === 'pair') tabs.push('多轮')
  const tab = tabs.includes(active) ? active : '网络'
  return (
    <section className="panel editor">
      <Tabs items={tabs} value={tab} change={setActive} />
      <div className="panel-body stack">
        {spec.protocol === 'http' && (tab === '网络' || tab === '请求' || tab === '响应') && (
          <label className="field">
            HTTP 消息方向
            <select
              aria-label="HTTP 消息方向"
              value={spec.http_mode}
              disabled={!!(spec.overrides.length || spec.exchanges.length || spec.http_pipelining)}
              onChange={(event) => {
                const http_mode = event.target.value as Scenario['http_mode']
                update({
                  http_mode,
                  ...(http_mode === 'request'
                    ? { response_body: '', response_headers: '', response_status: 200 }
                    : {}),
                  ...(http_mode === 'response'
                    ? { request_body: '', request_headers: '', method: 'GET', url: '/', host: '' }
                    : {}),
                })
              }}
            >
              <option value="pair">请求和响应</option>
              <option value="request">仅请求</option>
              <option value="response">仅响应</option>
            </select>
            <small>
              {spec.overrides.length || spec.exchanges.length || spec.http_pipelining
                ? '清空逐包编辑和附加轮次后可切换。'
                : spec.http_mode !== 'pair'
                  ? '仅写入一侧 HTTP 内容，TCP 握手、确认和关闭仍保留。'
                  : !spec.response_headers && spec.response_body === 'hello' && spec.response_status === 200
                    ? '将写入示例响应 200 OK / hello。切为单向会清空另一侧内容。'
                    : '切为单向会清空另一侧内容，误操作可撤销。'}
            </small>
          </label>
        )}
        {tab === '网络' ? (
          <NetworkFields spec={spec} update={update} />
        ) : tab === 'TCP' ? (
          <TcpFields spec={spec} update={update} />
        ) : tab === '多轮' ? (
          <Exchanges spec={spec} update={update} />
        ) : spec.protocol === 'http' ? (
          <HttpFields spec={spec} update={update} response={tab === '响应'} />
        ) : (
          <OtherFields spec={spec} update={update} />
        )}
      </div>
    </section>
  )
}
