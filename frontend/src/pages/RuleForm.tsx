import { zodResolver } from '@hookform/resolvers/zod'
import { useFieldArray, useForm, type Control, type FieldErrors, type UseFormRegister } from 'react-hook-form'
import { send, useAction, useApi } from '../api/hooks'
import { SEVERITIES, type Catalog, type Mapping, type Rule } from '../api/types'
import { Field, Modal } from '../components/ui'
import { FIELDS, OPS, fromDefinition, ruleSchema, toPayload, type RuleParsed, type RuleValues } from '../lib/ruleSchema'
import { label } from '../lib/format'

const blank = { field: 'category' as const, op: 'eq' as const, value: '' }

function Conditions({ name, title, control, register, errors }: {
  name: 'conditions' | 'then_conditions'; title: string; control: Control<RuleValues, unknown, RuleParsed>; register: UseFormRegister<RuleValues>; errors: FieldErrors<RuleValues>
}) {
  const { fields, append, remove } = useFieldArray({ control, name })
  const listError = errors[name]?.message ?? errors[name]?.root?.message
  return (
    <fieldset className="rounded border border-line p-2">
      <legend className="px-1 text-xs font-semibold text-mute">{title}</legend>
      {fields.map((f, i) => (
        <div key={f.id} className="mb-2 grid grid-cols-[1fr_1fr_1.4fr_auto] items-start gap-2">
          <select aria-label={`${title} field ${i + 1}`} className="input" {...register(`${name}.${i}.field`)}>{FIELDS.map((v) => <option key={v}>{v}</option>)}</select>
          <select aria-label={`${title} operator ${i + 1}`} className="input" {...register(`${name}.${i}.op`)}>{OPS.map((v) => <option key={v}>{v}</option>)}</select>
          <div>
            <input aria-label={`${title} value ${i + 1}`} className="input" {...register(`${name}.${i}.value`)} />
            {errors[name]?.[i]?.value && <p role="alert" className="text-xs text-sev-critical">{errors[name]?.[i]?.value?.message}</p>}
          </div>
          <button type="button" className="btn" aria-label={`Remove ${title} ${i + 1}`} onClick={() => remove(i)}>×</button>
        </div>
      ))}
      {listError && <p role="alert" className="mb-1 text-xs text-sev-critical">{listError}</p>}
      <button type="button" className="btn" disabled={fields.length >= 10} onClick={() => append(blank)}>Add condition</button>
    </fieldset>
  )
}

export default function RuleForm({ rule, onClose, onSaved }: { rule?: Rule; onClose: () => void; onSaved: (rule: Rule) => void }) {
  const catalog = useApi<Catalog>('/rules/mitre-catalog')
  const { register, handleSubmit, control, watch, formState: { errors } } = useForm<RuleValues, unknown, RuleParsed>({
    resolver: zodResolver(ruleSchema),
    defaultValues: rule
      ? { key: rule.key, name: rule.name, description: rule.description, severity: rule.severity as RuleValues['severity'], enabled: rule.enabled,
          ...fromDefinition(rule.definition), mitre: (rule.mitre as unknown as Mapping[]).map((m) => ({ technique_id: m.technique_id, rationale: m.rationale ?? '' })) }
      : { key: '', name: '', description: '', severity: 'medium', enabled: true, type: 'threshold', conditions: [blank], then_conditions: [],
          group_by: ['username'], window_seconds: 300, threshold: 5, distinct_field: '', suppression_seconds: 900, escalate_privileged: false,
          explanation: '$count events within $window seconds for $group.', mitre: [] },
  })
  const mitre = useFieldArray({ control, name: 'mitre' })
  const type = watch('type')
  const save = useAction(
    (v: RuleParsed) => rule ? send<Rule>('patch', `/rules/${rule.id}`, toPayload(v)) : send<Rule>('post', '/rules', { key: v.key, ...toPayload(v) }),
    rule ? 'Rule saved' : 'Rule created', onSaved)

  return (
    <Modal title={rule ? 'Edit detection rule' : 'New detection rule'} onClose={onClose}>
      <form noValidate onSubmit={handleSubmit((v) => save.mutate(v))} className="space-y-3">
        <Field label="Key" error={errors.key?.message}><input className="input" readOnly={!!rule} {...register('key')} /></Field>
        <Field label="Name" error={errors.name?.message}><input className="input" {...register('name')} /></Field>
        <Field label="Description" error={errors.description?.message}><textarea className="input" rows={2} {...register('description')} /></Field>
        <div className="grid grid-cols-2 gap-2">
          <Field label="Severity"><select className="input" {...register('severity')}>{SEVERITIES.map((s) => <option key={s} value={s}>{label(s)}</option>)}</select></Field>
          <Field label="Rule type"><select className="input" {...register('type')}>{['match', 'threshold', 'distinct', 'sequence'].map((t) => <option key={t} value={t}>{label(t)}</option>)}</select></Field>
        </div>
        <Conditions name="conditions" title="Condition" control={control} register={register} errors={errors} />
        {type === 'sequence' && <Conditions name="then_conditions" title="Then condition" control={control} register={register} errors={errors} />}
        {type !== 'match' && (
          <div className="grid grid-cols-2 gap-2">
            <Field label="Threshold" error={errors.threshold?.message}><input className="input" type="number" {...register('threshold')} /></Field>
            <Field label="Window (seconds)" error={errors.window_seconds?.message}><input className="input" type="number" {...register('window_seconds')} /></Field>
          </div>
        )}
        <fieldset>
          <legend className="text-xs font-medium text-mute">Group by (up to 3)</legend>
          <div className="flex flex-wrap gap-x-3">{FIELDS.map((v) => <label key={v} className="inline-flex items-center gap-1"><input type="checkbox" value={v} {...register('group_by')} />{v}</label>)}</div>
          {errors.group_by?.message && <p role="alert" className="text-xs text-sev-critical">{errors.group_by.message}</p>}
        </fieldset>
        {type === 'distinct' && (
          <Field label="Count distinct values of" error={errors.distinct_field?.message}>
            <select className="input" {...register('distinct_field')}><option value="">Choose…</option>{FIELDS.map((v) => <option key={v}>{v}</option>)}</select>
          </Field>
        )}
        <Field label="Suppression (seconds)" error={errors.suppression_seconds?.message}><input className="input" type="number" {...register('suppression_seconds')} /></Field>
        <Field label="Explanation ($count $distinct $window $group)" error={errors.explanation?.message}><textarea className="input" rows={2} {...register('explanation')} /></Field>
        <label className="flex items-center gap-2"><input type="checkbox" {...register('escalate_privileged')} />Raise severity for privileged accounts</label>
        <label className="flex items-center gap-2"><input type="checkbox" {...register('enabled')} />Enabled</label>
        <fieldset className="rounded border border-line p-2">
          <legend className="px-1 text-xs font-semibold text-mute">ATT&CK mappings</legend>
          {mitre.fields.map((f, i) => (
            <div key={f.id} className="mb-2 space-y-1">
              <Field label={`Technique ${i + 1}`} error={errors.mitre?.[i]?.technique_id?.message}>
                <select className="input" {...register(`mitre.${i}.technique_id`)}>
                  <option value="">Choose…</option>
                  {Object.entries(catalog.data?.techniques ?? {}).map(([id, t]) => <option key={id} value={id}>{id} {t.name}</option>)}
                </select>
              </Field>
              <Field label={`Rationale ${i + 1}`} error={errors.mitre?.[i]?.rationale?.message}><input className="input" {...register(`mitre.${i}.rationale`)} /></Field>
              <button type="button" className="btn" onClick={() => mitre.remove(i)}>Remove mapping</button>
            </div>
          ))}
          <button type="button" className="btn" disabled={mitre.fields.length >= 5 || !catalog.data} onClick={() => mitre.append({ technique_id: '', rationale: '' })}>Add technique</button>
        </fieldset>
        <p className="text-xs text-mute">Changes apply to new events only and are audited.</p>
        <div className="flex justify-end gap-2">
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button className="btn btn-primary" disabled={save.isPending || (!!rule && !catalog.data)}>Save rule</button>
        </div>
      </form>
    </Modal>
  )
}
