import { downloadHtml } from "./download-html";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Build the public pages independently so a failed shared dashboard dependency
// cannot strand the download page. Keep the first build's private routes intact.
export default defineConfig({
  plugins: [react(), downloadHtml],
  build: {
    emptyOutDir: false,
    modulePreload: false,
    copyPublicDir: false,
    rollupOptions: {
      input: ["index.html", "download/index.html", "privacy/index.html", "terms/index.html"],
      output: {
        hashCharacters: "hex",
        manualChunks(id) {
          if (id.endsWith("/src/main.tsx")) return "main";
          if (id.endsWith("/src/support.css")) return "support";
        },
      },
    },
  },
});
