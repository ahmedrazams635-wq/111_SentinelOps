import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { apiError } from './api/client'
import { AuthProvider } from './auth/AuthContext'
import { ToastProvider } from './components/toast'

export const makeQueryClient = () => new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 5000,
      // 4xx answers will not change on retry.
      retry: (count, error) => count < 1 && (apiError(error).status === 0 || apiError(error).status >= 500) && apiError(error).status !== 503,
    },
  },
})

export function Providers({ children, client }: { children: ReactNode; client: QueryClient }) {
  return (
    <QueryClientProvider client={client}>
      <ToastProvider>
        <AuthProvider>{children}</AuthProvider>
      </ToastProvider>
    </QueryClientProvider>
  )
}
