import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router'
import App from './App'
import './index.css'
import { Providers, makeQueryClient } from './Providers'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <BrowserRouter>
      <Providers client={makeQueryClient()}>
        <App />
      </Providers>
    </BrowserRouter>
  </StrictMode>,
)
