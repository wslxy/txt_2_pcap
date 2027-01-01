/** Browser-only index. Never sends files, stores them in a database or interprets user text. */
export const MiB = 1024 ** 2
export const MAX_BYTES = 256 * MiB
export const MAX_FRAMES = 2_000_000
const MAX_FLOWS = 4096
const BLOCK = 8192
const BILLION = 1_000_000_000n
const MAGIC = 0xa1b2c3d4
const NANOS = 0xa1b23c4d
const NG = 0x0a0d0d0a
const BOM = 0x1a2b3c4d
const LAYERS = ['其他', 'TCP', 'UDP', 'ICMP', 'ARP', 'IPv4 分片', 'IPv6 分片']

export interface Scan {
  frames: number
  bytes: number
  link: string
  ng: boolean
  protocols: Record<string, number>
  flows: { id: number; label: string; count: number }[]
  start: string
  end: string
  duration: number
  excludedFlows: number
  outOfOrder: boolean
  truncated: number
}
export interface Filters {
  first: string
  last: string
  start: string
  end: string
  protocol: string
  flow: number
  sort: boolean
  split: boolean
  maxPackets: string
  maxMiB: string
  seconds: string
}
export interface Part {
  from: number
  count: number
  bytes: number
}
export interface Plan {
  parts: Part[]
  count: number
  bytes: number
  timeReversed: boolean
}
export type Instruction =
  | { action: 'scan'; files: File[] }
  | { action: 'plan'; filters: Filters; revision: number }
  | { action: 'create'; index: number; revision: number }
  | { action: 'archive'; names: string[]; revision: number }
export type Notice =
  | { state: 'progress'; value: number }
  | { state: 'ready'; info: Scan }
  | { state: 'planned'; plan: Plan; revision: number }
  | { state: 'written'; output: Blob; revision: number }
  | { state: 'error'; error: string; revision?: number }

function assert(test: unknown, message: string): asserts test {
  if (!test) throw new Error(message)
}

/** At most 1 MiB of input per source is mapped, even when merging interleaved sessions. */
class WindowedReader {
  private base = 0
  private window = new DataView(new ArrayBuffer(0))
  constructor(readonly file: File) {}
  async read(offset: number, size: number) {
    assert(
      size >= 0 && size <= MiB && offset >= 0 && offset + size <= this.file.size,
      '记录长度超过文件边界或超出读取窗口，文件可能已截断。',
    )
    if (offset < this.base || offset + size > this.base + this.window.byteLength) {
      // Read backwards when sorting a reverse-clock capture. Otherwise each previous
      // frame would invalidate the window and cause another 1 MiB read.
      const base = offset < this.base ? Math.max(0, offset + size - MiB) : offset
      const loaded = new DataView(await this.file.slice(base, base + MiB).arrayBuffer())
      assert(loaded.byteLength >= offset - base + size, '无法完整读取文件。请重新选择原件。')
      this.base = base
      this.window = loaded
    }
    return new DataView(this.window.buffer, offset - this.base, size)
  }
}

// Compact columns keep two million entries within a predictable memory limit.
function block() {
  return {
    source: new Uint8Array(BLOCK),
    offset: new Uint32Array(BLOCK),
    captured: new Uint32Array(BLOCK),
    original: new Uint32Array(BLOCK),
    time: new BigUint64Array(BLOCK),
    layer: new Uint8Array(BLOCK),
    flow: new Uint16Array(BLOCK),
  }
}
function address(view: DataView, at: number, version: number) {
  if (version === 4) return [0, 1, 2, 3].map((i) => view.getUint8(at + i)).join('.')
  return '[' + Array.from({ length: 8 }, (_, n) => view.getUint16(at + n * 2).toString(16)).join(':') + ']'
}
function identify(view: DataView, link: number, file: number, iface: number) {
  const len = view.byteLength
  let start = link === 1 ? 14 : 4
  let type = link === 1 ? view.getUint16(12) : len > 4 && view.getUint8(4) >> 4 === 6 ? 0x86dd : 0x0800
  let vlan = ''
  if (type === 0x8100 && len >= 18) {
    vlan = ' VLAN ' + (view.getUint16(14) & 4095)
    type = view.getUint16(16)
    start += 4
  }
  if (type === 0x0806) return { layer: 4 }
  if (type !== 0x0800 && type !== 0x86dd) return { layer: 0 }
  const v = type === 0x0800 ? 4 : 6
  if (len < start + (v === 4 ? 20 : 40) || view.getUint8(start) >> 4 !== v) return { layer: 0 }
  let protocol = view.getUint8(start + (v === 4 ? 9 : 6))
  let transport = start + 40
  if (v === 4) {
    if (view.getUint16(start + 6) & 0x3fff) return { layer: 5 }
    transport = start + (view.getUint8(start) & 15) * 4
    if (transport < start + 20 || transport + 4 > start + view.getUint16(start + 2)) return { layer: 0 }
  } else {
    for (let n = 0; n < 12 && [0, 43, 44, 51, 60].includes(protocol); n++) {
      if (transport + 2 > len) return { layer: 0 }
      if (protocol === 44) return { layer: 6 }
      const size = view.getUint8(transport + 1)
      const next = view.getUint8(transport)
      transport += protocol === 51 ? (size + 2) * 4 : (size + 1) * 8
      protocol = next
    }
    if (transport + 4 > start + 40 + view.getUint16(start + 4)) return { layer: 0 }
  }
  if ((v === 4 && protocol === 1) || (v === 6 && protocol === 58)) return { layer: 3 }
  if (![6, 17].includes(protocol) || transport + 4 > len) return { layer: 0 }
  const layer = protocol === 6 ? 1 : 2
  const a = address(view, start + (v === 4 ? 12 : 8), v) + ':' + view.getUint16(transport)
  const b = address(view, start + (v === 4 ? 16 : 24), v) + ':' + view.getUint16(transport + 2)
  const endpoints = a < b ? a + ' ↔ ' + b : b + ' ↔ ' + a
  return {
    layer,
    label:
      '文件 ' + (file + 1) + (iface ? ' 接口 ' + iface : '') + vlan + ' · ' + LAYERS[layer] + ' ' + endpoints,
  }
}

interface Clock {
  scale: bigint
  offset: bigint
  snap: number
}
function clock(data: DataView, le: boolean): Clock {
  assert(data.getUint16(0, le) === 1, 'PCAPNG 仅支持 Ethernet 接口。')
  const snap = data.getUint32(4, le) || 65535
  let scale = 1_000_000n,
    offset = 0n
  for (let i = 8; i < data.byteLength; ) {
    assert(i + 4 <= data.byteLength, '接口选项头已截断。')
    const key = data.getUint16(i, le),
      size = data.getUint16(i + 2, le)
    i += 4
    const padded = Math.ceil(size / 4) * 4
    assert(i + padded <= data.byteLength, '接口选项已截断。')
    if (!key) {
      assert(!size, '选项终止符无效。')
      break
    }
    if (key === 9) {
      assert(size === 1, '时间精度选项无效。')
      const value = data.getUint8(i)
      scale = BigInt(value & 128 ? 2 : 10) ** BigInt(value & 127)
    }
    if (key === 14) {
      assert(size === 8, '时间偏移选项无效。')
      offset = data.getBigInt64(i, le)
    }
    i += padded
  }
  return { scale, offset, snap }
}

function integer(value: string, fallback: number, max: number, label: string) {
  if (value === '') return fallback
  const n = Number(value)
  assert(Number.isSafeInteger(n) && n > 0 && n <= max, label + '须为 1 至 ' + max + ' 的整数。')
  return n
}
function seconds(value: string, fallback: bigint) {
  if (!value.trim()) return fallback
  const m = /^(\d{1,10})(?:\.(\d{1,9}))?$/.exec(value.trim())
  assert(m, '相对时间须为非负十进制秒数，最多 9 位小数。')
  return BigInt(m[1]) * BILLION + BigInt((m[2] || '').padEnd(9, '0'))
}
function timestamp(t: bigint) {
  return (t / BILLION).toString() + '.' + (t % BILLION).toString().padStart(9, '0')
}

export class CaptureIndex {
  private readers: WindowedReader[] = []
  private chunks: ReturnType<typeof block>[] = []
  private count = 0
  private link = -1
  private little = true
  private nanos = false
  private snaplen = 0
  private isNG = false
  private groups = new Map<string, number>()
  private flows: Scan['flows'] = []
  private layers: Scan['protocols'] = {}
  private overflow = 0
  private truncated = 0
  private start = 1n << 64n
  private end = 0n
  private prev = 0n
  private reverse = false
  private order = new Uint32Array(0)
  private plan: Part[] = []
  private revision = -1
  constructor(private progress: (done: number) => void) {}

  private init(link: number, little: boolean, snap: number) {
    assert([0, 1, 108].includes(link), '只支持 Ethernet、NULL 和 LOOP 链路。')
    assert(snap >= (link === 1 ? 14 : 4) && snap <= 16 * MiB, '抓取上限 SnapLen 无效。')
    if (this.link < 0) {
      this.link = link
      this.little = little
    }
    assert(
      this.link === link && !(link === 0 && this.little !== little),
      '请选择相同链路类型的抓包。NULL 文件还需使用同一字节序。',
    )
    this.snaplen = Math.max(this.snaplen, snap)
  }

  private async add(
    file: number,
    offset: number,
    captured: number,
    original: number,
    time: bigint,
    snap: number,
    iface = 0,
  ) {
    assert(this.count < MAX_FRAMES, '输入合计超过 200 万个包。请先缩小输入。')
    assert(
      captured >= (this.link === 1 ? 14 : 4) &&
        captured <= Math.min(snap, this.link === 1 ? 65535 : 65579) &&
        captured <= original,
      '第 ' + (this.count + 1) + ' 包的记录长度或 SnapLen 无效。',
    )
    assert(time >= 0n && time < 0x100000000n * BILLION, '时间超出经典 PCAP 可表示范围。')
    if (captured !== original) this.truncated++
    if (time < this.prev) this.reverse = true
    this.prev = time
    if (time < this.start) this.start = time
    if (time > this.end) this.end = time
    if (time % 1000n) this.nanos = true
    const payload = await this.readers[file].read(offset, captured)
    const { layer, label } = identify(payload, this.link, file, iface)
    let flow = 0
    if (label) {
      flow = this.groups.get(label) || 0
      if (!flow && this.groups.size < MAX_FLOWS) {
        flow = this.groups.size + 1
        this.groups.set(label, flow)
        this.flows.push({ id: flow, label, count: 0 })
      }
      if (flow) this.flows[flow - 1].count++
      else this.overflow++
    }
    this.layers[LAYERS[layer]] = (this.layers[LAYERS[layer]] || 0) + 1
    const i = this.count % BLOCK
    if (i === 0) this.chunks.push(block())
    const column = this.chunks[this.chunks.length - 1]
    column.source[i] = file
    column.captured[i] = captured
    column.offset[i] = offset
    column.original[i] = original
    column.time[i] = time
    column.layer[i] = layer
    column.flow[i] = flow
    this.count++
  }

  private async scanClassic(file: number, header: DataView, report: (offset: number) => void) {
    const little = [MAGIC, NANOS].includes(header.getUint32(0, true))
    const magic = header.getUint32(0, little)
    assert(
      [MAGIC, NANOS].includes(magic) &&
        header.getUint16(4, little) === 2 &&
        header.getUint16(6, little) === 4,
      '无法识别文件。请选择 PCAP 2.4 或 Ethernet PCAPNG。',
    )
    const snap = header.getUint32(16, little)
    this.init(header.getUint32(20, little), little, snap)
    const nano = magic === NANOS
    if (nano) this.nanos = true
    const reader = this.readers[file]
    for (let pos = 24; pos < reader.file.size; ) {
      const record = await reader.read(pos, 16)
      const sec = record.getUint32(0, little),
        frac = record.getUint32(4, little)
      assert(frac < (nano ? 1e9 : 1e6), '时间戳小数部分超出范围。')
      const captured = record.getUint32(8, little)
      await this.add(
        file,
        pos + 16,
        captured,
        record.getUint32(12, little),
        BigInt(sec) * BILLION + BigInt(frac) * (nano ? 1n : 1000n),
        snap,
      )
      pos += 16 + captured
      report(pos)
    }
  }

  private async scanNG(file: number, report: (offset: number) => void) {
    this.isNG = true
    const reader = this.readers[file]
    let le = false,
      section = 0,
      iface = 0,
      blocks = 0
    let interfaces: Clock[] = []
    for (let pos = 0; pos < reader.file.size; ) {
      assert(++blocks <= MAX_FRAMES + 8192, 'PCAPNG 块数超过预扫上限。')
      const head = await reader.read(pos, 12)
      if (head.getUint32(0) === NG) {
        le = head.getUint32(8, true) === BOM
        assert(head.getUint32(8, le) === BOM, '节头字节序无效。')
        interfaces = []
        section++
      }
      const type = head.getUint32(0, le),
        length = head.getUint32(4, le)
      assert(
        length >= 12 && length % 4 === 0 && pos + length <= reader.file.size,
        'PCAPNG 块长度无效或尾部截断。',
      )
      if (type === NG) {
        assert(length >= 28 && (await reader.read(pos + 12, 2)).getUint16(0, le) === 1, '仅支持 PCAPNG 1.x。')
      } else if (type === 1) {
        assert(length >= 20 && length <= MiB && ++iface <= 1024, '接口信息过大、过多或被截断。')
        const opts = clock(await reader.read(pos + 8, length - 12), le)
        this.init(1, le, opts.snap)
        interfaces.push(opts)
      } else if (type === 3) {
        throw new Error('简单包块没有时间戳，无法无损转为经典 PCAP。请先在原工具中另存。')
      } else if (type === 2 || type === 6) {
        assert(length >= 32, 'PCAPNG 包记录头被截断。')
        const data = await reader.read(pos + 8, 20)
        const id = type === 2 ? data.getUint16(0, le) : data.getUint32(0, le)
        const opts = interfaces[id]
        assert(opts, '包记录引用了未定义的接口。')
        const ticks = (BigInt(data.getUint32(4, le)) << 32n) + BigInt(data.getUint32(8, le))
        assert((ticks * BILLION) % opts.scale === 0n, '时间戳无法精确转换为纳秒，请改用原文件。')
        const captured = data.getUint32(12, le)
        assert(32 + Math.ceil(captured / 4) * 4 <= length, '抓取内容超过 PCAPNG 包边界。')
        await this.add(
          file,
          pos + 28,
          captured,
          data.getUint32(16, le),
          (ticks * BILLION) / opts.scale + opts.offset * BILLION,
          Math.min(opts.snap, 65535),
          iface - interfaces.length + id + 1,
        )
      }
      const tail = await reader.read(pos + length - 4, 4)
      assert(tail.getUint32(0, le) === length, 'PCAPNG 块头尾长度不一致。')
      pos += length
      report(pos)
    }
    assert(section > 0, '缺少 PCAPNG 节头。')
  }

  async scan(files: File[]): Promise<Scan> {
    const bytes = files.reduce((n, f) => n + f.size, 0)
    assert(
      files.length > 0 && files.length <= 20 && bytes <= MAX_BYTES,
      '一次预扫最多 20 份文件，合计不超过 256 MiB。',
    )
    this.readers = files.map((file) => new WindowedReader(file))
    let base = 0,
      old = -1
    const tick = (offset: number) => {
      const pct = Math.floor(((base + offset) * 100) / Math.max(bytes, 1))
      if (pct !== old) {
        this.progress(pct)
        old = pct
      }
    }
    for (const [i, file] of files.entries()) {
      const previous = this.count
      try {
        const head = await this.readers[i].read(0, 24)
        if (head.getUint32(0) === NG) await this.scanNG(i, tick)
        else await this.scanClassic(i, head, tick)
        assert(previous !== this.count, '没有可以提取的数据包。')
      } catch (e) {
        throw new Error('第 ' + (i + 1) + ' 份文件 · ' + (e instanceof Error ? e.message : '读取失败'))
      }
      base += file.size
    }
    return {
      frames: this.count,
      bytes,
      ng: this.isNG,
      protocols: this.layers,
      link: this.link === 1 ? 'Ethernet' : this.link === 0 ? 'NULL' : 'LOOP',
      start: timestamp(this.start),
      end: timestamp(this.end),
      duration: Number(this.end - this.start) / 1e9,
      flows: this.flows,
      excludedFlows: this.overflow,
      outOfOrder: this.reverse,
      truncated: this.truncated,
    }
  }

  private time(n: number) {
    return this.chunks[Math.floor(n / BLOCK)].time[n % BLOCK]
  }
  prepare(filters: Filters, revision: number): Plan {
    this.revision = -1
    const first = integer(filters.first, 1, this.count, '起始包号'),
      last = integer(filters.last, this.count, this.count, '结束包号')
    const start = seconds(filters.start, 0n),
      end = seconds(filters.end, this.end - this.start)
    assert(first <= last && start <= end, '起始包号或相对时间不能大于结束值。')
    const packets = filters.split ? integer(filters.maxPackets, 5000, 5000, '每份包数') : this.count
    const size = filters.split ? Number(filters.maxMiB || '16') : 320
    assert(size >= 0.1 && (!filters.split || size <= 16), '每份大小须为 0.1 至 16 MiB。')
    const span = filters.split ? seconds(filters.seconds, 0n) : 0n
    assert(!filters.split || !filters.seconds || span > 0n, '分段时长必须大于零。')
    const protocol = LAYERS.indexOf(filters.protocol)
    const order = new Uint32Array(last - first + 1)
    let count = 0
    for (let i = first - 1; i < last; i++) {
      const row = this.chunks[Math.floor(i / BLOCK)],
        j = i % BLOCK
      if (protocol >= 0 && row.layer[j] !== protocol) continue
      if (filters.flow && row.flow[j] !== filters.flow) continue
      const relative = row.time[j] - this.start
      if (relative >= start && relative <= end) order[count++] = i
    }
    assert(count > 0, '当前范围没有匹配的数据包，请调整条件。')
    this.order = order.subarray(0, count)
    if (filters.sort && this.reverse) this.order.sort((a, b) => Number(this.time(a) - this.time(b)))
    const parts: Part[] = []
    let part: Part | undefined,
      bytes = 0,
      partTime = 0n,
      prev = 0n,
      timeReversed = false
    for (let i = 0; i < count; i++) {
      const n = order[i],
        row = this.chunks[Math.floor(n / BLOCK)],
        j = n % BLOCK
      const time = row.time[j],
        len = 16 + row.captured[j]
      if (time < prev) timeReversed = true
      if (
        !part ||
        part.count >= packets ||
        part.bytes + len > size * MiB ||
        (span > 0n && time - partTime >= span)
      ) {
        part = { from: i, bytes: 24, count: 0 }
        parts.push(part)
        bytes += 24
        partTime = time
        assert(parts.length <= 10000, '分卷超过 10000 份，请缩小范围或提高每份包数。')
      }
      part.count++
      part.bytes += len
      bytes += len
      prev = time
    }
    assert(!timeReversed || span === 0n, '时间存在倒退。按时长分割时请先勾选按时间排列。')
    this.revision = revision
    this.plan = parts
    return { count, bytes, parts, timeReversed }
  }

  async create(index: number, revision: number) {
    const part = this.plan[index]
    assert(this.revision === revision && part, '筛选条件已变化，请重新预览范围。')
    const le = this.little,
      nano = this.nanos
    const header = new DataView(new ArrayBuffer(24))
    header.setUint32(0, nano ? NANOS : MAGIC, le)
    header.setUint16(4, 2, le)
    header.setUint16(6, 4, le)
    header.setUint32(16, this.snaplen, le)
    header.setUint32(20, this.link, le)
    const segments: BlobPart[] = [header.buffer]
    let window = new Uint8Array(Math.min(MiB, part.bytes)),
      written = 0,
      total = 24,
      lastProgress = -1
    for (let k = 0; k < part.count; k++) {
      const n = this.order[part.from + k],
        row = this.chunks[Math.floor(n / BLOCK)],
        j = n % BLOCK
      const length = row.captured[j]
      if (written + 16 + length > window.length) {
        segments.push(window.slice(0, written).buffer)
        window = new Uint8Array(MiB)
        written = 0
      }
      const payload = await this.readers[row.source[j]].read(row.offset[j], length)
      const record = new DataView(window.buffer, written, 16)
      const time = row.time[j]
      record.setUint32(0, Number(time / BILLION), le)
      record.setUint32(4, Number((time % BILLION) / (nano ? 1n : 1000n)), le)
      record.setUint32(8, length, le)
      record.setUint32(12, row.original[j], le)
      window.set(new Uint8Array(payload.buffer, payload.byteOffset, length), written + 16)
      written += 16 + length
      total += 16 + length
      const pct = Math.floor((total * 50) / part.bytes)
      if (pct !== lastProgress) {
        this.progress(pct)
        lastProgress = pct
      }
    }
    segments.push(window.slice(0, written).buffer)
    const output = new Blob(segments, { type: 'application/vnd.tcpdump.pcap' })
    assert(total === part.bytes && output.size === total, '导出大小不一致，已中止。')
    // Read back every emitted record from Blob, independently checking timestamp, lengths and exact payload.
    const check = new WindowedReader(new File([output], 'verify.pcap'))
    const tested = await check.read(0, 24)
    assert(
      tested.getUint32(0, le) === (nano ? NANOS : MAGIC) && tested.getUint32(20, le) === this.link,
      '输出文件头异常。',
    )
    let pos = 24
    for (let k = 0; k < part.count; k++) {
      const n = this.order[part.from + k],
        row = this.chunks[Math.floor(n / BLOCK)],
        j = n % BLOCK
      const record = await check.read(pos, 16)
      const stamp =
        BigInt(record.getUint32(0, le)) * BILLION + BigInt(record.getUint32(4, le)) * (nano ? 1n : 1000n)
      const length = record.getUint32(8, le)
      assert(
        stamp === row.time[j] && length === row.captured[j] && record.getUint32(12, le) === row.original[j],
        '输出时刻或记录长度异常。',
      )
      const payload = await check.read(pos + 16, length)
      const original = await this.readers[row.source[j]].read(row.offset[j], length)
      for (let i = 0; i < length; i++)
        if (payload.getUint8(i) !== original.getUint8(i)) throw new Error('输出帧内容与原件不符。')
      pos += 16 + length
      const pct = 50 + Math.floor((pos * 50) / part.bytes)
      if (pct !== lastProgress) {
        this.progress(pct)
        lastProgress = pct
      }
    }
    assert(pos === output.size, '输出记录边界不一致。')
    return output
  }
}
