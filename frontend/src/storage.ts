const memoryStore = new Map<string, string>()

export function safeGet(key: string): string | null {
  if (memoryStore.has(key)) return memoryStore.get(key) ?? null
  try {
    return window.localStorage.getItem(key)
  } catch {
    return null
  }
}

export function safeSet(key: string, value: string): void {
  try {
    window.localStorage.setItem(key, value)
    memoryStore.delete(key)
  } catch {
    memoryStore.set(key, value)
  }
}
