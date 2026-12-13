import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import App from './App'
import { ConfirmProvider } from './components'
import '@xyflow/react/dist/style.css'
import './style.css'
// iOS Safari ignores user-scalable=no: stop its pinch gesture zooming the page.
document.addEventListener('gesturestart', (e) => e.preventDefault())
createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ConfirmProvider>
      <App />
    </ConfirmProvider>
  </StrictMode>,
)
