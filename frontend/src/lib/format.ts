export const label = (value: string) => value.replace(/[_.]/g, ' ').replace(/^\w/, (c) => c.toUpperCase()).replace(/^Soc\b/, 'SOC')

export function when(iso: string | null | undefined): string {
  if (!iso) return '—'
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? '—' : d.toISOString().replace('T', ' ').slice(0, 19) + 'Z'
}

export const RANGES = { '24h': 1, '7d': 7, '30d': 30, '90d': 90, '365d': 365 } as const
export type Range = keyof typeof RANGES

/** Start of a look-back window, rounded to the minute so query keys stay stable. */
export function rangeStart(range: Range, now = Date.now()): string {
  return new Date(Math.floor(now / 60000) * 60000 - RANGES[range] * 86400000).toISOString()
}

/** datetime-local value (treated as UTC, like the rest of the UI) to ISO 8601. */
export const utcInput = (value: string) => (value ? `${value.length === 16 ? `${value}:00` : value}Z` : '')
