// frontend/tailwind.config.js
/** @type {import('tailwindcss').Config} */
export default {
  content: [
    './index.html',
    './src/**/*.{js,jsx}'
  ],
  theme: {
    extend: {
      fontFamily: {
        sans: ['"IBM Plex Sans"', 'system-ui', '-apple-system', 'BlinkMacSystemFont', '"Segoe UI"', 'sans-serif'],
        mono: ['"IBM Plex Mono"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'Monaco', 'Consolas', 'monospace']
      },
      colors: {
        paper: 'rgb(var(--sc-paper) / <alpha-value>)',
        stone: 'rgb(var(--sc-stone) / <alpha-value>)',
        inset: 'rgb(var(--sc-inset) / <alpha-value>)',
        'on-accent': 'rgb(var(--sc-on-accent) / <alpha-value>)',
        ink: {
          DEFAULT: 'rgb(var(--sc-ink) / <alpha-value>)',
          secondary: 'rgb(var(--sc-ink-secondary) / <alpha-value>)',
          muted: 'rgb(var(--sc-ink-muted) / <alpha-value>)'
        },
        pine: {
          DEFAULT: 'rgb(var(--sc-blue) / <alpha-value>)',
          hover: 'rgb(var(--sc-blue-hover) / <alpha-value>)',
          soft: 'rgb(var(--sc-blue-soft) / <alpha-value>)',
          ink: 'rgb(var(--sc-blue-ink) / <alpha-value>)'
        },
        cyanledger: {
          DEFAULT: 'rgb(var(--sc-cyan) / <alpha-value>)',
          ink: 'rgb(var(--sc-cyan-ink) / <alpha-value>)'
        },
        crimson: {
          DEFAULT: 'rgb(var(--sc-crimson) / <alpha-value>)',
          soft: 'rgb(var(--sc-crimson-soft) / <alpha-value>)',
          ink: 'rgb(var(--sc-crimson-ink) / <alpha-value>)'
        },
        ochre: {
          DEFAULT: 'rgb(var(--sc-ochre) / <alpha-value>)',
          soft: 'rgb(var(--sc-ochre-soft) / <alpha-value>)',
          ink: 'rgb(var(--sc-ochre-ink) / <alpha-value>)'
        }
      },
      borderRadius: {
        none: '0px',
        xs: '2px',
        sm: '3px',
        DEFAULT: '4px',
        md: '4px',
        lg: '4px'
      }
    }
  },
  plugins: []
};
