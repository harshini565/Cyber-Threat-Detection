/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        navy: {
          950: "#050b18",
          900: "#0a1326",
          800: "#0f1c36",
          700: "#162647",
          600: "#1e3561",
        },
        cyber: {
          cyan: "#06b6d4",
          blue: "#3b82f6",
          indigo: "#6366f1",
          emerald: "#10b981",
          amber: "#f59e0b",
          rose: "#ef4444",
        },
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "-apple-system", "sans-serif"],
        mono: ["JetBrains Mono", "Consolas", "monospace"],
      },
      boxShadow: {
        glow: "0 0 24px rgba(59, 130, 246, 0.18)",
        "glow-cyan": "0 0 20px rgba(6, 182, 212, 0.22)",
      },
    },
  },
  plugins: [],
};
