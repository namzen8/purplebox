import { defineConfig } from "vite";
import vue from "@vitejs/plugin-vue";

// The controller serves the built files from dist/ at /, so assets must use relative paths.
export default defineConfig({
  plugins: [vue()],
  base: "./",
  build: { outDir: "dist", emptyOutDir: true },
});
