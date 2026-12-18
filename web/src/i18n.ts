import { useSyncExternalStore } from 'react'
import glossary from './terminology.json' with { type: 'json' }
import messages from './messages.json' with { type: 'json' }

export type Language = 'zh-CN' | 'en'
export type Terminology = 'standard' | 'botanical'
export type DisplayLocale = { language: Language; terminology: Terminology; showStandardTerms: boolean }
export type Concept = keyof typeof glossary
const storageKey = 'spearmint-locale'
const listeners = new Set<() => void>()

function readLocale(): DisplayLocale {
  try {
    const settings = JSON.parse(localStorage.getItem(storageKey) || '{}')
    return {
      language: settings.language === 'en' ? 'en' : 'zh-CN',
      terminology: settings.terminology === 'botanical' ? 'botanical' : 'standard',
      showStandardTerms: settings.showStandardTerms !== false,
    }
  } catch {
    return { language: 'zh-CN', terminology: 'standard', showStandardTerms: true }
  }
}

let current = readLocale()
export const currentLocale = () => current
function notify(value: DisplayLocale) {
  current = value
  if (typeof document !== 'undefined') document.documentElement.lang = current.language
  for (const callback of listeners) callback()
}
if (typeof document !== 'undefined') document.documentElement.lang = current.language
if (typeof window !== 'undefined') window.addEventListener('storage', event => {
  if (event.key === storageKey || event.key === null) notify(readLocale())
})

function subscribe(callback: () => void) {
  listeners.add(callback)
  return () => { listeners.delete(callback) }
}
export const useDisplay = () => useSyncExternalStore(subscribe, currentLocale)
export function saveLocale(value: DisplayLocale) {
  localStorage.setItem(storageKey, JSON.stringify(value))
  notify(value)
}

function index(locale: DisplayLocale) {
  return (locale.language === 'en' ? 2 : 0) + (locale.terminology === 'botanical' ? 1 : 0)
}

export function term(key: Concept, locale = current) {
  return glossary[key][index(locale)]
}

// Only authored UI strings enter the catalog. Format values once, after lookup.
// User data, commands, raw logs and technical identifiers are opaque.
export function uiText(key: string, ...values: unknown[]) {
  const row = Object.hasOwn(glossary, key) ? glossary[key as Concept] :
    Object.hasOwn(messages, key) ? messages[key as keyof typeof messages] : undefined
  const template = row?.[index(current)] ?? key
  return values.length ? template.replace(/\{(\d+)\}/g, (slot, i) =>
    Number(i) < values.length ? String(values[Number(i)]) : slot) : template
}
