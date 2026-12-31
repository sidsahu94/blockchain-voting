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
        serif: ['"Source Serif 4"', 'Georgia', 'Cambria', '"Times New Roman"', 'serif'],
        sans: ['"Public Sans"', 'system-ui', '-apple-system', 'BlinkMacSystemFont', '"Segoe UI"', 'sans-serif'],
        mono: ['"Fira Code"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'Monaco', 'Consolas', 'monospace']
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
          DEFAULT: 'rgb(var(--sc-teal) / <alpha-value>)',
          hover: 'rgb(var(--sc-teal-hover) / <alpha-value>)',
          soft: 'rgb(var(--sc-teal-soft) / <alpha-value>)',
          ink: 'rgb(var(--sc-teal-ink) / <alpha-value>)'
        },
        cyanledger: {
          DEFAULT: 'rgb(var(--sc-accent) / <alpha-value>)',
          ink: 'rgb(var(--sc-accent-ink) / <alpha-value>)'
        },
        copper: {
          DEFAULT: 'rgb(var(--sc-copper) / <alpha-value>)',
          ink: 'rgb(var(--sc-copper-ink) / <alpha-value>)'
        },
        crimson: {
          DEFAULT: 'rgb(var(--sc-red) / <alpha-value>)',
          soft: 'rgb(var(--sc-red-soft) / <alpha-value>)',
          ink: 'rgb(var(--sc-red-ink) / <alpha-value>)'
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
