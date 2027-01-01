// SPDX-License-Identifier: GPL-3.0-or-later
import tailwindcss from "@tailwindcss/vite"
import react from "@vitejs/plugin-react"
import { defineConfig } from "vite"

export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes("/node_modules/d3-hierarchy/")) return "hierarchy"
          if (id.includes("/node_modules/zrender/")) return "zrender"
          if (id.includes("/node_modules/echarts/")) return "echarts"
        },
      },
    },
  },
  server: { host: "127.0.0.1", port: 1420, strictPort: true },
})
