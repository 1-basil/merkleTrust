import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

// The dev server proxies /api to the FastAPI backend, so the browser talks to one
// origin and the backend needs no CORS configuration. Override the target with
// VITE_API_TARGET (e.g. VITE_API_TARGET=http://192.168.1.10:8000 npm run dev).
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  const proxy = { '/api': { target: env.VITE_API_TARGET || 'http://localhost:8000', changeOrigin: true } };
  return {
    plugins: [react(), tailwindcss()],
    build: { assetsInlineLimit: 0 }, // the content security policy allows no data: fonts
    server: { port: 5173, proxy },
    preview: { port: 4173, proxy },
  };
});
