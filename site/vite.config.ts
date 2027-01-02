import { downloadHtml } from "./download-html";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { resolve } from "node:path";

export default defineConfig({
  plugins: [react(), downloadHtml],
  resolve: { dedupe: ["react", "react-dom"] },
  server: { fs: { allow: [".", "../tauri/src/features/PersonalRelay.tsx", "../tauri/src/features/PersonalRelay.css", "../tauri/src/features/secureEndpoint.ts"] } },
  build: {
    rollupOptions: {
      input: {
        aixadmin: resolve(__dirname, "aixadmin/index.html"),
        home: resolve(__dirname, "index.html"),
        download: resolve(__dirname, "download/index.html"),
        privacy: resolve(__dirname, "privacy/index.html"),
        terms: resolve(__dirname, "terms/index.html"),
        verify: resolve(__dirname, "verify/index.html"),
        passwordReset: resolve(__dirname, "password-reset/index.html"),
        webssh: resolve(__dirname, "webssh/index.html"),
        cliAuth: resolve(__dirname, "cli-auth/index.html"),
        dashboard: resolve(__dirname, "dashboard/index.html")
      }
    }
  }
});
