/** ZIP32 store-only, no network dependency. Bounded by the capture plan and volume limit. */
const table = Uint32Array.from({ length: 256 }, (_, i) => {
  for (let j = 0; j < 8; j++) i = (i >>> 1) ^ ((i & 1) === 1 ? 0xedb88320 : 0)
  return i
})

async function crc32(blob: Blob) {
  let crc = 0xffffffff
  const chunk = 1024 * 1024
  for (let offset = 0; offset < blob.size; offset += chunk) {
    const data = new Uint8Array(await blob.slice(offset, offset + chunk).arrayBuffer())
    for (const byte of data) crc = (crc >>> 8) ^ table[(crc ^ byte) & 255]
  }
  return (crc ^ 0xffffffff) >>> 0
}

// Archive names are generated locally, never copied from capture comments or uploaded paths.
export async function volumeZip(names: string[], create: (index: number) => Promise<Blob>) {
  if (!names.length || names.length > 1000) throw new Error('打包仅支持 1 至 1,000 个分卷。')
  const entries: BlobPart[] = [],
    directory: BlobPart[] = []
  let offset = 0,
    directorySize = 0
  for (const [i, name] of names.entries()) {
    if (!name.endsWith('.pcap') || /[\\/:\0]/.test(name)) throw new Error('分卷文件名无效。')
    const body = await create(i)
    const checksum = await crc32(body)
    const filename = new TextEncoder().encode(name)
    const header = new DataView(new ArrayBuffer(30))
    header.setUint32(0, 0x04034b50, true)
    header.setUint16(4, 20, true)
    header.setUint16(6, 0x0800, true) // UTF-8 filenames
    header.setUint16(12, 0x21, true) // Fixed 1980-01-01, independent of local clock
    header.setUint32(14, checksum, true)
    header.setUint32(18, body.size, true)
    header.setUint32(22, body.size, true)
    header.setUint16(26, filename.length, true)
    entries.push(header.buffer, filename, body)
    const entry = new DataView(new ArrayBuffer(46))
    entry.setUint32(0, 0x02014b50, true)
    entry.setUint16(4, 20, true)
    new Uint8Array(entry.buffer, 6, 26).set(new Uint8Array(header.buffer, 4, 26))
    entry.setUint32(42, offset, true)
    directory.push(entry.buffer, filename)
    offset += header.byteLength + filename.length + body.size
    directorySize += entry.byteLength + filename.length
  }
  const end = new DataView(new ArrayBuffer(22))
  end.setUint32(0, 0x06054b50, true)
  end.setUint16(8, names.length, true)
  end.setUint16(10, names.length, true)
  end.setUint32(12, directorySize, true)
  end.setUint32(16, offset, true)
  const archive = new Blob([...entries, ...directory, end.buffer], { type: 'application/zip' })
  if (archive.size !== offset + directorySize + end.byteLength)
    throw new Error('分卷归档长度异常，已中止下载。')
  return archive
}
