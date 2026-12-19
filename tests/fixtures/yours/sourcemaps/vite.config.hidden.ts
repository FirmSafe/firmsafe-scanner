import { defineConfig } from "vite";

export default defineConfig({
  build: {
    // sourcemap: true in a comment must not trigger
    sourcemap: "hidden",
    hidden: true,
  },
});
