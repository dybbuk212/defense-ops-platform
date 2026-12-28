// Build EXPORT — un seul fichier HTML autonome (double-clic, file://).
//
//   npm run build:full   (depuis frontend/)
//   → dist-full/index.html : JS/CSS/logo/données démo INLINÉS, base './',
//     mode démo forcé. À copier tel quel : il s'ouvre sans serveur.
//     (Le build normal `npm run build` reste inchangé pour les Workers /
//     nginx ; les données démo y sont servies en fichiers /demo/*.json,
//     le repli embarqué ne sert que sous file://.)
import { defineConfig, mergeConfig } from 'vite';
import { viteSingleFile } from 'vite-plugin-singlefile';
import base from './vite.config';

export default mergeConfig(
  base,
  defineConfig({
    base: './',
    plugins: [viteSingleFile()],
    define: {
      'import.meta.env.VITE_DEMO': '"1"',
    },
    build: {
      outDir: 'dist-full',
      sourcemap: false,
      cssCodeSplit: false,
      assetsInlineLimit: 100_000_000,
    },
  }),
);
