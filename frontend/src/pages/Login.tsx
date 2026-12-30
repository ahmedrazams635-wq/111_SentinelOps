import { zodResolver } from '@hookform/resolvers/zod'
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { Navigate, useLocation } from 'react-router'
import { z } from 'zod'
import { apiError } from '../api/client'
import { useAuth } from '../auth/AuthContext'
import { Field } from '../components/ui'

const schema = z.object({
  email: z.string().trim().min(1, 'Email is required').max(254).pipe(z.email('Enter a valid email address')),
  password: z.string().min(1, 'Password is required').max(128),
})
type Values = z.infer<typeof schema>

export default function Login() {
  const { status, login } = useAuth()
  const [failure, setFailure] = useState('')
  const location = useLocation()
  const { register, handleSubmit, resetField, formState: { errors, isSubmitting } } = useForm<Values>({ resolver: zodResolver(schema) })
  const from = (location.state as { from?: string } | null)?.from
  // Only same-app paths: never follow a value that could leave the site.
  if (status === 'in') return <Navigate to={from && /^\/(?!\/)/.test(from) ? from : '/'} replace />

  const submit = handleSubmit(async ({ email, password }) => {
    setFailure('')
    try {
      await login(email, password)
    } catch (error) {
      resetField('password')
      setFailure(apiError(error).message)
    }
  })

  return (
    <main className="mx-auto mt-24 max-w-sm px-4">
      <form noValidate onSubmit={submit} className="space-y-3 rounded-md border border-line bg-panel p-5">
        <h1 className="text-lg font-semibold">⛨ SentinelOps</h1>
        <p className="text-mute">Sign in to the Security Operations Center. Authorized use only.</p>
        {failure && <p role="alert" className="rounded border border-sev-critical p-2">✖ {failure}</p>}
        <Field label="Email" error={errors.email?.message}>
          <input className="input" type="email" autoComplete="username" {...register('email')} />
        </Field>
        <Field label="Password" error={errors.password?.message}>
          <input className="input" type="password" autoComplete="current-password" {...register('password')} />
        </Field>
        <button className="btn btn-primary w-full" disabled={isSubmitting}>{isSubmitting ? 'Signing in…' : 'Sign in'}</button>
      </form>
    </main>
  )
}
