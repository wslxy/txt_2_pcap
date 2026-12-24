import { useState, type FormEvent } from 'react'
import { NumberField, TextField } from './Fields'
import { Failure, Modal } from './ui'
import type { Packet, PacketSpec } from './model'

interface Props {
  packet: Packet
  edit?: PacketSpec
  close: () => void
  apply: (edit: PacketSpec) => Promise<void>
}

export default function PacketEdit({ packet, edit, close, apply }: Props) {
  const [value, setValue] = useState<PacketSpec>(edit || { index: packet.index })
  const [error, setError] = useState<Error | null>(null)
  const [busy, setBusy] = useState(false)
  const { Ethernet, IPv4, IPv6, TCP, UDP, ICMP, ARP } = packet.layers
  function update(next: Partial<PacketSpec>) {
    setValue((v) => ({ ...v, ...next }))
  }
  async function submit(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    try {
      const fields = Object.fromEntries(
        Object.entries(value).filter(([, entry]) => entry != null && entry !== ''),
      )
      await apply({ ...fields, index: packet.index })
      close()
    } catch (err) {
      setError(err as Error)
    } finally {
      setBusy(false)
    }
  }
  return (
    <Modal
      title={'编辑数据包 #' + packet.index}
      close={() => {
        if (!busy) close()
      }}
    >
      <form className="stack" onSubmit={submit}>
        <p className="muted">留空时使用自动值。修改后会重新构造会话并检查结构。</p>
        <div className="form-grid">
          <TextField
            label="源 MAC"
            value={value.src_mac || ''}
            change={(src_mac) => update({ src_mac })}
            placeholder={String(Ethernet.src)}
          />
          <TextField
            label="目标 MAC"
            value={value.dst_mac || ''}
            change={(dst_mac) => update({ dst_mac })}
            placeholder={String(Ethernet.dst)}
          />
          <TextField
            label="源 IP"
            value={value.src || ''}
            change={(src) => update({ src })}
            placeholder={packet.src}
          />
          <TextField
            label="目标 IP"
            value={value.dst || ''}
            change={(dst) => update({ dst })}
            placeholder={packet.dst}
          />
          <NumberField
            label="Unix 时间（秒）"
            value={value.time ?? null}
            min={0}
            step="any"
            placeholder={String(packet.time)}
            change={(time) => update({ time: time ?? undefined })}
          />
          {!ARP && (
            <NumberField
              label={IPv6 ? 'Hop Limit' : 'TTL'}
              min={1}
              max={255}
              value={value.ttl ?? null}
              placeholder={String(IPv4?.ttl ?? IPv6?.hop_limit)}
              change={(ttl) => update({ ttl: ttl ?? undefined })}
            />
          )}
          {(TCP || UDP) && (
            <>
              <NumberField
                label="源端口"
                min={1}
                max={65535}
                value={value.sport ?? null}
                placeholder={String(packet.sport)}
                change={(sport) => update({ sport: sport ?? undefined })}
              />
              <NumberField
                label="目标端口"
                min={1}
                max={65535}
                value={value.dport ?? null}
                placeholder={String(packet.dport)}
                change={(dport) => update({ dport: dport ?? undefined })}
              />
            </>
          )}
          {TCP && (
            <>
              <TextField
                label="Flags（FSRPAUECN）"
                value={value.flags || ''}
                placeholder={packet.flags}
                change={(flags) => update({ flags: flags.toUpperCase() })}
              />
              <NumberField
                label="Window"
                min={0}
                max={65535}
                value={value.window ?? null}
                placeholder={String(TCP.window)}
                change={(window) => update({ window: window ?? undefined })}
              />
              <NumberField
                label="Seq"
                min={0}
                max={4294967295}
                value={value.seq ?? null}
                placeholder={String(packet.seq)}
                change={(seq) => update({ seq: seq ?? undefined })}
              />
              <NumberField
                label="Ack"
                min={0}
                max={4294967295}
                value={value.ack ?? null}
                placeholder={String(packet.ack)}
                change={(ack) => update({ ack: ack ?? undefined })}
              />
            </>
          )}
          {ICMP && (
            <>
              <NumberField
                label="ICMP Type"
                min={0}
                max={255}
                value={value.icmp_type ?? null}
                placeholder={String(ICMP.type)}
                change={(icmp_type) => update({ icmp_type: icmp_type ?? undefined })}
              />
              <NumberField
                label="ICMP Code"
                min={0}
                max={255}
                value={value.icmp_code ?? null}
                placeholder={String(ICMP.code)}
                change={(icmp_code) => update({ icmp_code: icmp_code ?? undefined })}
              />
            </>
          )}
          {!ARP && (
            <label className="field full">
              载荷 HEX
              <textarea
                value={value.payload_hex || ''}
                className="mono"
                placeholder="68 65 6c 6c 6f"
                onChange={(e) => update({ payload_hex: e.target.value })}
              />
            </label>
          )}
        </div>
        <Failure error={error} />
        <div className="row end">
          <button
            type="button"
            className="btn"
            disabled={busy}
            onClick={() => setValue({ index: packet.index })}
          >
            重置字段
          </button>
          <button type="submit" className="btn primary" disabled={busy}>
            {busy ? '正在检查…' : '检查并应用'}
          </button>
        </div>
      </form>
    </Modal>
  )
}
