/** Client-side mirror of the backend rule format. The server validates again and is authoritative. */
import { z } from 'zod'

export const FIELDS = ['category', 'action', 'outcome', 'severity', 'username', 'src_ip', 'dst_ip', 'dst_port', 'host', 'resource', 'process', 'source_type', 'privileged', 'off_hours'] as const
export const OPS = ['eq', 'ne', 'in', 'not_in', 'contains', 'startswith', 'exists'] as const
const BOOL = new Set(['privileged', 'off_hours'])
const INT = new Set(['dst_port'])

const condition = z.object({ field: z.enum(FIELDS), op: z.enum(OPS), value: z.string().trim().min(1, 'Value is required') })
  .superRefine((c, ctx) => {
    const bad = (message: string) => ctx.addIssue({ code: 'custom', path: ['value'], message })
    const values = c.op === 'in' || c.op === 'not_in' ? c.value.split(',').map((v) => v.trim()) : [c.value]
    if (values.length > 100) bad('At most 100 values')
    if (c.op === 'exists' || BOOL.has(c.field)) {
      if (!values.every((v) => v === 'true' || v === 'false')) bad('Enter true or false')
    } else if (INT.has(c.field) && !values.every((v) => /^\d{1,5}$/.test(v))) bad('Enter a port number')
    if ((c.op === 'contains' || c.op === 'startswith') && (BOOL.has(c.field) || INT.has(c.field))) bad('This operator applies to text fields only')
  })

const int = (min: number, max: number) => z.coerce.number<string | number>().int('Whole number').min(min, `At least ${min}`).max(max, `At most ${max}`)

export const ruleSchema = z.object({
  key: z.string().trim().regex(/^[a-z0-9-]{3,64}$/, '3-64 lower-case letters, digits or hyphens'),
  name: z.string().trim().min(3, 'At least 3 characters').max(150),
  description: z.string().trim().min(1, 'Description is required').max(1000),
  severity: z.enum(['informational', 'low', 'medium', 'high', 'critical']),
  enabled: z.boolean(),
  type: z.enum(['match', 'threshold', 'distinct', 'sequence']),
  conditions: z.array(condition).min(1, 'Add a condition').max(10),
  then_conditions: z.array(condition).max(10),
  group_by: z.array(z.enum(FIELDS)).max(3, 'At most 3 fields'),
  window_seconds: int(1, 86400),
  threshold: int(1, 1000),
  distinct_field: z.union([z.enum(FIELDS), z.literal('')]),
  suppression_seconds: int(0, 86400),
  escalate_privileged: z.boolean(),
  explanation: z.string().trim().min(1, 'Explanation is required').max(500),
  mitre: z.array(z.object({
    technique_id: z.string().min(1, 'Choose a technique'),
    rationale: z.string().trim().min(10, 'At least 10 characters').max(500),
  })).max(5),
}).superRefine((r, ctx) => {
  const bad = (path: string, message: string) => ctx.addIssue({ code: 'custom', path: [path], message })
  if (r.type !== 'match' && r.group_by.length === 0) bad('group_by', 'Aggregating rules need at least one group-by field')
  if (r.type === 'distinct' && !r.distinct_field) bad('distinct_field', 'Choose the field to count')
  if (r.type === 'sequence' && r.then_conditions.length === 0) bad('then_conditions', 'Sequence rules need a follow-up condition')
})

export type RuleValues = z.input<typeof ruleSchema>
export type RuleParsed = z.output<typeof ruleSchema>
type Condition = { field: string; op: string; value: unknown }

function typed(c: RuleParsed['conditions'][number]) {
  const cast = (v: string) => (c.op === 'exists' || BOOL.has(c.field) ? v === 'true' : INT.has(c.field) ? Number(v) : v)
  return { field: c.field, op: c.op, value: c.op === 'in' || c.op === 'not_in' ? c.value.split(',').map((v) => cast(v.trim())) : cast(c.value) }
}

export function toPayload(v: RuleParsed) {
  const match = v.type === 'match'
  return {
    name: v.name, description: v.description, severity: v.severity, enabled: v.enabled, mitre: v.mitre,
    definition: {
      type: v.type, conditions: v.conditions.map(typed),
      then_conditions: v.type === 'sequence' ? v.then_conditions.map(typed) : [],
      group_by: v.group_by, window_seconds: v.window_seconds, threshold: match ? 1 : v.threshold,
      distinct_field: v.type === 'distinct' ? v.distinct_field : null,
      suppression_seconds: v.suppression_seconds, escalate_privileged: v.escalate_privileged, explanation: v.explanation,
    },
  }
}

export function fromDefinition(definition: Record<string, unknown>) {
  const conditions = (list: unknown) => ((list as Condition[] | undefined) ?? []).map((c) => ({
    field: c.field, op: c.op, value: Array.isArray(c.value) ? c.value.join(', ') : String(c.value),
  })) as RuleValues['conditions']
  return {
    type: definition.type as RuleValues['type'],
    conditions: conditions(definition.conditions), then_conditions: conditions(definition.then_conditions),
    group_by: (definition.group_by ?? []) as RuleValues['group_by'],
    window_seconds: Number(definition.window_seconds ?? 300), threshold: Number(definition.threshold ?? 1),
    distinct_field: (definition.distinct_field ?? '') as RuleValues['distinct_field'],
    suppression_seconds: Number(definition.suppression_seconds ?? 900),
    escalate_privileged: Boolean(definition.escalate_privileged), explanation: String(definition.explanation ?? ''),
  }
}
