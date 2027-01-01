import { useSyncExternalStore } from 'react'
import { safeGet, safeSet } from './storage'
export type Locale = 'zh' | 'en'
function subscribe(listener: () => void) {
  window.addEventListener('studio-language', listener)
  return () => window.removeEventListener('studio-language', listener)
}
export function language(): Locale {
  return safeGet('studio.language') === 'en' ? 'en' : 'zh'
}
export function useLanguage() {
  return useSyncExternalStore(subscribe, language)
}
export function setLanguage(value: Locale) {
  safeSet('studio.language', value)
  window.dispatchEvent(new Event('studio-language'))
}
