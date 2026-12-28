import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Serveur de développement : localhost uniquement, jamais exposé au réseau.
// (Un serveur Vite joignable depuis le réseau = exécution de code à distance
// pour quiconque peut l'atteindre — CVE critique « network-exposed dev
// server ». Pour un accès distant volontaire, passer explicitement
// `--host` sur la ligne de commande, en connaissance de cause.)
export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    strictPort: true,
    fs: {
      // Seuls les fichiers du projet sont servis ; les fichiers sensibles
      // (.env, clés) restent interdits même s'ils sont dans l'arbre.
      strict: true,
      deny: ['.env', '.env.*', '*.pem', '*.key', '*.p12', '*.pfx'],
    },
    proxy: {
      // L'API est proxifiée : le navigateur ne parle qu'à une seule origine.
      '/api': {
        target: 'http://127.0.0.1:4000',
        changeOrigin: true,
      },
    },
  },
  preview: {
    host: '127.0.0.1',
    port: 4173,
    strictPort: true,
  },
  build: { outDir: 'dist', sourcemap: true },
});
