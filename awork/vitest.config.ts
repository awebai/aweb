import { defineConfig } from 'vitest/config';

// These tests need the server that `run-unit.sh` starts.
export default defineConfig({
  test: {
    root: import.meta.dirname,
    include: ['tests/*.test.ts'],
    testTimeout: 30_000,
  },
});
