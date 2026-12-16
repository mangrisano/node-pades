import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';

const directory = new URL('./target/dependency/', import.meta.url);
const manifest = readFileSync(new URL('./dependencies.sha256', import.meta.url), 'utf8');
const expected = new Map(manifest.trim().split(/\r?\n/).map(line => {
    const [hash, name] = line.split('  ');
    return [name, hash];
}));

for (const entry of readdirSync(directory, { withFileTypes: true })) {
    if (!entry.isFile() || !expected.has(entry.name)) {
        throw new Error(`Unexpected DSS dependency: ${entry.name}`);
    }
    const hash = createHash('sha256').update(readFileSync(new URL(entry.name, directory))).digest('hex');
    if (hash !== expected.get(entry.name)) throw new Error(`SHA-256 mismatch: ${entry.name}`);
    expected.delete(entry.name);
}
if (expected.size) throw new Error(`Missing DSS dependencies: ${[...expected.keys()].join(', ')}`);
