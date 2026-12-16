import { defineConfig } from 'vitest/config';

export default defineConfig({
    test: {
        environment: 'node',
        include: ['tests/interop.ts', 'tests/dss.ts'],
        testTimeout: 120000,
    },
});
