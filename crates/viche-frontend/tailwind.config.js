/**
 * Tailwind config for the Viche frontend.
 *
 * This replaces the `https://cdn.tailwindcss.com` play-CDN script that used to
 * sit in index.html alongside an inline `tailwind.config = {...}` block. That
 * CDN ships a runtime JIT compiler, which Tailwind explicitly documents as
 * not-for-production and which cannot coexist with a strict CSP (it builds and
 * injects stylesheets at runtime, and is a third-party script inside the page
 * that handles the voter's session).
 *
 * Theme: "Civic" — a light, ballot-like look meant to read as trustworthy to
 * voters who know nothing about cryptography. `brand` is a cobalt scale
 * anchored on #2346d6 (brand-600, the primary action colour); `ink` is the
 * body text colour and `paper` the page background. Onest is self-hosted,
 * see styles/app.css.
 *
 * Content scanning covers the Rust sources because every class name in this
 * app lives inside a Leptos `view!` macro (`class="..."`), which is just a
 * string literal as far as Tailwind's extractor is concerned.
 */
module.exports = {
  content: [
    "./index.html",
    "./src/**/*.rs",
  ],
  theme: {
    extend: {
      colors: {
        brand: {
          50: "#f3f6ff",
          100: "#e8ecfb",
          200: "#c9d3f6",
          300: "#9fb0ee",
          400: "#6b84e3",
          500: "#3c5cdc",
          600: "#2346d6",
          700: "#1d3fbf",
          800: "#1a3399",
          900: "#1d2f7a",
        },
        ink: "#14161c",
        paper: "#f4f5f8",
      },
      fontFamily: {
        sans: ["Onest", "ui-sans-serif", "system-ui", "sans-serif"],
      },
    },
  },
  // `poll_list.rs` builds a badge class list with `format!("... {}", classes)`
  // where `classes` is chosen from a fixed set of literals; those literals are
  // all present verbatim in the source, so the extractor finds them. If a
  // future component ever composes class names from fragments, add them here.
  safelist: [],
  plugins: [],
};
