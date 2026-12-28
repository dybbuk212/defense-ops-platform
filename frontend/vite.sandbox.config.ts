// Config LOCALE de prévisualisation (sable) — ne pas livrer dans le projet.
// Autorise l'hôte de preview Arena ; la config livrée (vite.config.ts) reste
// cantonnée à 127.0.0.1 sans allowedHosts étendu.
import { defineConfig, mergeConfig } from 'vite';
import base from './vite.config';

export default mergeConfig(base, defineConfig({
  server: { allowedHosts: true },
  preview: { allowedHosts: true },
}));
