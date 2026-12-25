/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        midnight: 'rgb(var(--bg-canvas) / <alpha-value>)',
        surface: {
          DEFAULT: 'rgb(var(--bg-surface) / <alpha-value>)',
          elevated: 'rgb(var(--bg-elevated) / <alpha-value>)',
          hover: 'rgb(var(--bg-hover) / var(--bg-hover-alpha))',
        },
        line: {
          DEFAULT: 'rgb(var(--border-rgb) / var(--border-alpha))',
          strong: 'rgb(var(--border-rgb) / var(--border-strong-alpha))',
        },
        ink: {
          primary: 'rgb(var(--text-primary) / <alpha-value>)',
          secondary: 'rgb(var(--text-secondary) / <alpha-value>)',
          muted: 'rgb(var(--text-muted) / <alpha-value>)',
        },
        cyber: {
          cyan: '#00D9FF',
          blue: '#3B82F6',
          violet: '#8B5CF6',
          emerald: '#10B981',
          amber: '#F59E0B',
          orange: '#F97316',
          rose: '#F43F5E',
        },
      },
      fontFamily: {
        sans: ['Inter', 'Geist', 'system-ui', '-apple-system', 'Segoe UI', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'],
      },
      boxShadow: {
        glass: '0 1px 0 0 rgba(255,255,255,0.04) inset, 0 12px 32px -12px rgba(0,0,0,0.55)',
        'glow-cyan': '0 0 0 1px rgba(0,217,255,0.28), 0 8px 30px -10px rgba(0,217,255,0.22)',
        'glow-blue': '0 0 0 1px rgba(59,130,246,0.28), 0 8px 30px -10px rgba(59,130,246,0.22)',
      },
      borderRadius: {
        xl: '0.875rem',
        '2xl': '1.125rem',
      },
      keyframes: {
        scanline: {
          '0%': { transform: 'translateY(-100%)', opacity: '0' },
          '20%': { opacity: '0.65' },
          '80%': { opacity: '0.65' },
          '100%': { transform: 'translateY(420%)', opacity: '0' },
        },
        shimmer: {
          '100%': { transform: 'translateX(100%)' },
        },
      },
      animation: {
        scanline: 'scanline 5.5s linear infinite',
        shimmer: 'shimmer 1.8s infinite',
      },
    },
  },
  plugins: [],
};
