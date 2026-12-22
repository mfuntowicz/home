import { sveltekit } from "@sveltejs/kit/vite";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [sveltekit()],
  server: {
    // The fixture client imports the shared protocol/v1 JSON files directly.
    fs: {
      allow: [".."],
    },
  },
});
