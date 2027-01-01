/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        soc: {
          bg: '#090d16',
          panel: '#111827',
          border: '#1f2937',
          accent: '#38bdf8',
        },
      },
    },
  },
  plugins: [],
};
