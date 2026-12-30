import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  const apiBaseUrl = env.VITE_API_BASE_URL;
  const aiServiceBaseUrl = env.VITE_AI_SERVICE_BASE_URL;

  const proxy = {};
  if (apiBaseUrl) {
    proxy['/api'] = {
      target: apiBaseUrl,
      changeOrigin: true,
      configure: (server) => {
        server.on('proxyReq', (proxyRequest) => proxyRequest.removeHeader('origin'));
      },
    };
  }
  if (aiServiceBaseUrl) {
    proxy['/ai'] = {
      target: aiServiceBaseUrl,
      changeOrigin: true,
      configure: (server) => {
        server.on('proxyReq', (proxyRequest) => proxyRequest.removeHeader('origin'));
      },
    };
  }

  return {
    plugins: [react()],
    server: {
      proxy: Object.keys(proxy).length ? proxy : undefined,
    },
  };
});
