/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        // Palette « défense » : bleu nuit, acier, alerte.
        night: { 900: '#080c14', 800: '#0d1220', 700: '#141b2d', 600: '#1c2537' },
        steel: { 400: '#8fa3bf', 300: '#b6c4d8', 200: '#d3dced' },
        alert: { 500: '#e2564a', 400: '#f0776c' },
        ok: { 500: '#2fa36b', 400: '#4cc48a' },
        warn: { 500: '#d99a2b', 400: '#eeb955' },
      },
      fontFamily: { mono: ['ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'] },
    },
  },
  plugins: [],
};
