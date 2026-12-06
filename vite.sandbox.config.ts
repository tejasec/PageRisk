import { defineConfig } from 'vite';
import { resolve } from 'node:path';

export default defineConfig({
  root: resolve(__dirname, 'src/sandbox'),
  base: './',
  build: {
    outDir: resolve(__dirname, 'dist/sandbox'),
    emptyOutDir: true,
    sourcemap: false,
  },
  resolve: {
    alias: {
      '@core': resolve(__dirname, 'src/core'),
      '@ui': resolve(__dirname, 'src/ui'),
    },
  },
});
