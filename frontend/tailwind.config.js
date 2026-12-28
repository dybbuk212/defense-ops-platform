/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        // Palette « défense » : bleu nuit, acier, alerte.
        night: { 900: '#0d0f12', 800: '#15181d', 700: '#1d232c', 600: '#262c35' },
        steel: { 400: '#8a94a3', 300: '#c2ccd8', 200: '#d5dbe3', 100: '#eef2f7' },
        alert: { 500: '#e2564a', 400: '#f0776c' },
        ok: { 500: '#2fa36b', 400: '#4cc48a' },
        warn: { 500: '#d99a2b', 400: '#eeb955' },
        dop: { bg: '#0d0f12', panel: '#15181d', border: '#262c35', accent: '#00a3ff', muted: '#8a94a3', text: '#d5dbe3' },
      },
      fontFamily: {
        sans: ['Inter', 'Segoe UI', '-apple-system', 'BlinkMacSystemFont', 'Roboto', 'Helvetica Neue', 'Arial', 'sans-serif'],
        mono: ['JetBrains Mono', 'SFMono-Regular', 'Consolas', 'Liberation Mono', 'Menlo', 'monospace'],
      },
    },
  },
  plugins: [],
};
