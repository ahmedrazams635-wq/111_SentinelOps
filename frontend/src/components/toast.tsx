import { createContext, useCallback, useContext, useState, type ReactNode } from 'react'

type Kind = 'success' | 'error'
interface Toast { id: number; kind: Kind; text: string }
const Context = createContext<(kind: Kind, text: string) => void>(() => {})
export const useToast = () => useContext(Context)

let nextId = 0

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<Toast[]>([])
  const dismiss = (id: number) => setItems((list) => list.filter((t) => t.id !== id))
  const push = useCallback((kind: Kind, text: string) => {
    const id = ++nextId
    setItems((list) => [...list.slice(-3), { id, kind, text }])
    setTimeout(() => dismiss(id), kind === 'error' ? 9000 : 4000)
  }, [])
  return (
    <Context.Provider value={push}>
      {children}
      <div aria-live="polite" className="fixed right-4 bottom-4 z-50 flex max-w-sm flex-col gap-2">
        {items.map((t) => (
          <div key={t.id} role={t.kind === 'error' ? 'alert' : 'status'}
            className={`rounded border bg-raised px-3 py-2 shadow-lg ${t.kind === 'error' ? 'border-sev-critical' : 'border-ok'}`}>
            <span className="mr-3">{t.kind === 'error' ? '✖' : '✔'} {t.text}</span>
            <button className="text-mute" aria-label="Dismiss notification" onClick={() => dismiss(t.id)}>×</button>
          </div>
        ))}
      </div>
    </Context.Provider>
  )
}
