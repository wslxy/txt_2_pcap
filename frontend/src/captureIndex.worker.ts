import { CaptureIndex, type Instruction, type Notice } from './captureIndex'
import { volumeZip } from './volumeZip'

const send = (message: Notice) => globalThis.postMessage(message)
let volume = 0,
  total = 1,
  last = -1
const index = new CaptureIndex((value) => {
  const pct = Math.floor((volume * 100 + value) / total)
  if (pct !== last) {
    send({ state: 'progress', value: pct })
    last = pct
  }
})
self.onmessage = async ({ data }: MessageEvent<Instruction>) => {
  try {
    volume = 0
    total = 1
    last = -1
    if (data.action === 'scan') send({ state: 'ready', info: await index.scan(data.files) })
    else if (data.action === 'plan')
      send({ state: 'planned', plan: index.prepare(data.filters, data.revision), revision: data.revision })
    else if (data.action === 'archive') {
      total = data.names.length
      const output = await volumeZip(data.names, (i) => {
        volume = i
        return index.create(i, data.revision)
      })
      send({ state: 'written', output, revision: data.revision })
    } else
      send({
        state: 'written',
        output: await index.create(data.index, data.revision),
        revision: data.revision,
      })
  } catch (e) {
    send({
      state: 'error',
      error: e instanceof Error ? e.message : '处理失败，请检查原文件。',
      revision: data.action === 'scan' ? undefined : data.revision,
    })
  }
}
