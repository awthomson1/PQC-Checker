import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

// The API sends no CORS headers, so the browser must reach it same-origin.
// In dev (and `vite preview`) /check and /health are proxied to the API.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "");
  const target = env.API_URL || "http://127.0.0.1:8080";
  const proxy = {
    "/check": { target, changeOrigin: true },
    "/health": { target, changeOrigin: true },
  };
  return { plugins: [react()], server: { proxy }, preview: { proxy } };
});
