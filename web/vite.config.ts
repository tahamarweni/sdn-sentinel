import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// In development the API runs locally on :8502 (SENTINEL_DEV_IDENTITY set).
export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    proxy: {
      "/api": { target: "http://127.0.0.1:8502", ws: true },
      "/healthz": "http://127.0.0.1:8502",
    },
  },
  build: {
    target: "es2022",
    sourcemap: false,
    chunkSizeWarningLimit: 1200,
    rollupOptions: {
      output: {
        // Long-lived vendor chunks: app releases do not invalidate them.
        manualChunks(id: string) {
          if (!id.includes("node_modules")) return undefined;
          if (id.includes("echarts") || id.includes("zrender")) return "vendor-charts";
          if (id.includes("@xyflow") || id.includes("d3-")) return "vendor-graph";
          if (id.includes("framer-motion") || id.includes("motion-")) return "vendor-motion";
          return "vendor";
        },
      },
    },
  },
  test: {
    environment: "jsdom",
  },
});
