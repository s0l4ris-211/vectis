/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ["Inter", "-apple-system", "Segoe UI", "Roboto", "sans-serif"],
      },
      colors: {
        // Sidebar / brand surface — deep navy
        ink: {
          950: "#08051a",
          900: "#0d0b22",
          800: "#141230",
          700: "#1c1940",
          600: "#28255a",
        },
        // Primary accent — electric violet
        violet: {
          50:  "#f3f0ff",
          100: "#e8e3ff",
          200: "#d4caff",
          300: "#b8a8ff",
          400: "#9b84ff",
          500: "#7c5cf0",
          600: "#6d3ff0",
          700: "#5a2fd4",
          800: "#4823a8",
          900: "#381b84",
        },
        // Canvas / page background
        canvas: "#f0f2f8",
        // Card surface
        surface: "#ffffff",
        // Borders
        border: { DEFAULT: "#e4e4f0", strong: "#c8c8e0" },
        // Semantic status colors (muted variants for badges)
        danger:  { 50: "#fef2f2", 100: "#fee2e2", 500: "#ef4444", 600: "#dc2626", 700: "#b91c1c" },
        warning: { 50: "#fffbeb", 100: "#fef3c7", 500: "#f59e0b", 600: "#d97706", 700: "#b45309" },
        success: { 50: "#f0fdf4", 100: "#dcfce7", 500: "#22c55e", 600: "#16a34a", 700: "#15803d" },
        info:    { 50: "#eff6ff", 100: "#dbeafe", 500: "#3b82f6", 600: "#2563eb", 700: "#1d4ed8" },
        // Text hierarchy
        text: {
          primary:   "#111827",
          secondary: "#4b5563",
          muted:     "#9ca3af",
          inverse:   "#ffffff",
        },
      },
      boxShadow: {
        card:  "0 1px 3px rgba(0,0,0,0.06), 0 4px 16px rgba(0,0,0,0.06)",
        "card-hover": "0 4px 12px rgba(0,0,0,0.10), 0 8px 32px rgba(0,0,0,0.08)",
        modal: "0 20px 60px rgba(0,0,0,0.25)",
        input: "0 0 0 3px rgba(109,63,240,0.15)",
      },
      borderRadius: {
        "2xl": "1rem",
        "3xl": "1.25rem",
      },
      animation: {
        "fade-in": "fadeIn 0.2s ease",
        "slide-up": "slideUp 0.2s ease",
        "pulse-soft": "pulseSoft 2s ease-in-out infinite",
      },
      keyframes: {
        fadeIn:    { "0%": { opacity: 0 },            "100%": { opacity: 1 } },
        slideUp:   { "0%": { opacity: 0, transform: "translateY(8px)" }, "100%": { opacity: 1, transform: "none" } },
        pulseSoft: { "0%,100%": { opacity: 1 },       "50%": { opacity: 0.6 } },
      },
    },
  },
  plugins: [],
};
