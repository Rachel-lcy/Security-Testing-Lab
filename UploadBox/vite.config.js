// UploadBox/vite.config.js
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Strict CSP for DEV (allow HMR websocket)
const CSP = [
  "default-src 'self'",
  "base-uri 'self'",            // <- fixes 'no fallback' finding
  "form-action 'self'",         // <- fixes 'no fallback' finding
  "script-src 'self'",
  "style-src 'self'",           // <- remove 'unsafe-inline' to fix ZAP warning
  "img-src 'self' data:",
  "font-src 'self' data:",
  "connect-src 'self' ws://localhost:5173", // allow Vite HMR WS
  "object-src 'none'",
  "frame-ancestors 'none'"
].join('; ')

// Dev-only middleware to block hidden/backup files (fixes Hidden File Found)
function denyHiddenFilesPlugin() {
  return {
    name: 'deny-hidden-files',
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        const url = req.url || ''
        if (
          /\/\.(git|svn|hg)(\/|$)/i.test(url) ||
          /\.((env|log|bak|old|backup|swp|tmp|zip|tar|gz|7z))$/i.test(url) ||
          /\/\.DS_Store$/i.test(url)
        ) {
          res.statusCode = 404
          return res.end()
        }
        next()
      })
    }
  }
}

export default defineConfig({
  plugins: [denyHiddenFilesPlugin(), react()],
  server: {
    headers: {
      'Content-Security-Policy': CSP,
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff'
    }
  },
  // shrink comments to reduce "Suspicious Comments" in static assets
  build: {
    minify: 'terser',
    terserOptions: { format: { comments: false } }
  }
})
