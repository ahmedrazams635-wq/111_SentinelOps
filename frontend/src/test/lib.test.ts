import { describe, expect, it } from 'vitest'
import { toCsv } from '../lib/csv'
import { label, utcInput, when } from '../lib/format'
import { fromDefinition, ruleSchema, toPayload } from '../lib/ruleSchema'
import { rule } from './fixtures'

describe('CSV export', () => {
  it('neutralises spreadsheet formulas and escapes quotes', () => {
    const csv = toCsv(['value'], [['=HYPERLINK("x")'], ['+1'], ['-2'], ['@cmd'], ['  =1'], [-5], [null], ['plain']])
    expect(csv.split('\r\n').slice(1)).toEqual(['"\'=HYPERLINK(""x"")"', '"\'+1"', '"\'-2"', '"\'@cmd"', '"\'  =1"', '"-5"', '""', '"plain"'])
  })
})

describe('formatting', () => {
  it('treats datetime inputs and timestamps as UTC', () => {
    expect(utcInput('2026-12-30T10:05')).toBe('2026-12-30T10:05:00Z')
    expect(utcInput('')).toBe('')
    expect(when('2026-12-30T10:05:00+02:00')).toBe('2026-12-30 08:05:00Z')
    expect(label('soc_analyst')).toBe('SOC analyst')
  })
})

describe('rule validation', () => {
  const base = () => {
    const r = rule()
    return { key: r.key, name: r.name, description: r.description, severity: 'medium' as const, enabled: true, mitre: [], ...fromDefinition(r.definition) }
  }
  const messages = (value: unknown) => ruleSchema.safeParse(value).error?.issues.map((i) => i.message) ?? []

  it('round-trips a stored definition with typed values', () => {
    const payload = toPayload(ruleSchema.parse({ ...base(), conditions: [{ field: 'dst_port', op: 'in', value: '22, 3389' }, { field: 'privileged', op: 'eq', value: 'true' }] }))
    expect(payload.definition.conditions.map((c) => c.value)).toEqual([[22, 3389], true])
  })

  it('rejects definitions the backend would refuse', () => {
    expect(messages({ ...base(), group_by: [] })).toContain('Aggregating rules need at least one group-by field')
    expect(messages({ ...base(), type: 'distinct' })).toContain('Choose the field to count')
    expect(messages({ ...base(), type: 'sequence' })).toContain('Sequence rules need a follow-up condition')
    expect(messages({ ...base(), conditions: [{ field: 'dst_port', op: 'eq', value: 'ssh' }] })).toContain('Enter a port number')
    expect(messages({ ...base(), window_seconds: 100000 })).toContain('At most 86400')
  })
})
