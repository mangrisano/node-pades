import { defineConfig } from 'vitest/config';

export default defineConfig({
    test: {
        environment: 'node',
        include: ['tests/interop.ts'],
        testTimeout: 120000,
    },
});
