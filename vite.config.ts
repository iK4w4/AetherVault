/// <reference types="vitest/config" />
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig(() => {
  return {
    plugins: [react(), tailwindcss()],
    server: {
      port: 1420,
      strictPort: true,
    },
    test: {
      // The strength/audit suites pay a one-time zxcvbn
      // dictionary load on their first evaluation; on a slow
      // or shared CI machine that alone can pass the 5s
      // default test timeout and flake the run.
      testTimeout: 30_000,
    },
  };
});
