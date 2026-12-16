import { defineConfig } from 'vitest/config';

export default defineConfig({
    test: {
        environment: 'node',
        include: ['tests/interop.ts', 'tests/dss.ts', 'tests/verapdf.ts'],
        testTimeout: 120000,
    },
});
