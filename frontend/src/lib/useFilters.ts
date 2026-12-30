import { useSearchParams } from 'react-router'

/** Filters and page number kept in the URL, so views are linkable and survive reload. */
export function useFilters() {
  const [params, setParams] = useSearchParams()
  const value = (key: string) => params.get(key) ?? ''
  const set = (changes: Record<string, string>) => {
    setParams((current) => {
      const next = new URLSearchParams(current)
      for (const [k, v] of Object.entries(changes)) {
        if (v) next.set(k, v)
        else next.delete(k)
      }
      if (!('page' in changes)) next.delete('page')
      return next
    }, { replace: true })
  }
  const page = Math.max(1, Number(value('page')) || 1)
  return { value, set, page, reset: () => setParams({}, { replace: true }) }
}
