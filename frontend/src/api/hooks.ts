import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useToast } from '../components/toast'
import { apiError, get, send } from './client'
import type { Page, UserRef } from './types'

export function useApi<T>(url: string, params?: Record<string, unknown>, options: { enabled?: boolean; refetchInterval?: number } = {}) {
  return useQuery({
    queryKey: [url, params ?? {}],
    queryFn: () => get<T>(url, params),
    placeholderData: keepPreviousData,
    ...options,
  })
}

export const usePage = <T>(url: string, params: Record<string, unknown>, options?: { enabled?: boolean; refetchInterval?: number }) =>
  useApi<Page<T>>(url, params, options)

/** Mutation with a toast, then every cached view is refetched. A 409 also refetches: someone else changed it. */
export function useAction<V = void, R = unknown>(run: (vars: V) => Promise<R>, success: string, onDone?: (result: R) => void) {
  const client = useQueryClient()
  const toast = useToast()
  return useMutation({
    mutationFn: run,
    onSuccess: (result) => {
      toast('success', success)
      void client.invalidateQueries()
      onDone?.(result)
    },
    onError: (error) => {
      const e = apiError(error)
      toast('error', [e.message, ...e.fields].join(' '))
      if (e.status === 409 || e.status === 403) void client.invalidateQueries()
    },
  })
}

export function useAssignees() {
  const query = useQuery({ queryKey: ['/users/assignees'], queryFn: () => get<UserRef[]>('/users/assignees'), staleTime: 60000 })
  const list = query.data ?? []
  const name = (id: string | null | undefined, empty = 'Unassigned') =>
    !id ? empty : (list.find((u) => u.id === id)?.full_name ?? `User ${id.slice(0, 8)}`)
  return { list, name }
}

export { send }
