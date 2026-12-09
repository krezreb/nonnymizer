import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// /api goes to web/server.py, which runs the Python engine.
export default defineConfig({
  plugins: [vue()],
  server: { proxy: { '/api': 'http://127.0.0.1:8765' } },
})
