import process from "node:process";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";
import tailwindcss from "@tailwindcss/vite";

// The API runs on 8001 by default. Override with VITE_API_PROXY if needed.
const apiProxy = {
  "/api": {
    target: process.env.VITE_API_PROXY ?? "http://127.0.0.1:8001",
    changeOrigin: true,
  },
};

// https://vite.dev/config/
export default defineConfig({
  plugins: [tailwindcss(), react()],
  server: { port: 7642, proxy: apiProxy },
  preview: { port: 4173, proxy: apiProxy },
});
