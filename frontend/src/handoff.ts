import type { Scenario } from './model'

// Router history stores only short-lived, project-scoped references, never pasted messages.
interface Transfer {
  projectId: string
  scenario: Partial<Scenario>
  name: string
  compareId?: string
  compareFlow?: number
  notes?: string[]
  expires: number
}
const transfers = new Map<string, Transfer>()
const tools = new Map<string, { projectId: string; hex: string; expires: number }>()
export function makeToolLink(projectId: string, hex: string) {
  const toolId = crypto.randomUUID()
  while (tools.size >= 5) tools.delete(tools.keys().next().value!)
  tools.set(toolId, { projectId, hex, expires: Date.now() + 600000 })
  return { toolId }
}
export function readToolLink(projectId: string, key: string) {
  const input = tools.get(key)
  return input?.projectId === projectId && input.expires > Date.now() ? input.hex : undefined
}
export function makeDraftLink(
  projectId: string,
  scenario: Partial<Scenario>,
  name: string,
  compareId?: string,
  compareFlow?: number,
  notes?: string[],
) {
  const id = crypto.randomUUID()
  for (const [key, item] of transfers) if (item.expires < Date.now()) transfers.delete(key)
  while (transfers.size >= 5) transfers.delete(transfers.keys().next().value!)
  transfers.set(id, {
    projectId,
    scenario,
    name: name.slice(0, 120),
    compareId,
    compareFlow,
    notes,
    expires: Date.now() + 600000,
  })
  return { projectId, transferId: id }
}
export function readDraftLink(projectId: string, key: string) {
  const value = transfers.get(key)
  return value?.projectId === projectId && value.expires > Date.now() ? value : null
}
export function forgetTransfers(projectId: string) {
  for (const [key, item] of tools) if (item.projectId === projectId) tools.delete(key)
  for (const [key, item] of transfers) if (item.projectId === projectId) transfers.delete(key)
}
