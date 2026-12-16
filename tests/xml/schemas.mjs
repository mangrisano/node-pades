import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const cwd = fileURLToPath(new URL('./target/', import.meta.url));
const imports = [
    ['ds.xsd', 'www.w3.org/TR/2002/REC-xmldsig-core-20020212/xmldsig-core-schema.xsd',
        '35cf8197da812c85e40d57891b35c94187569ed474a2dac813ce5090dafcd35c'],
    ['xades.xsd', 'uri.etsi.org/01903/v1.3.2/XAdES.xsd',
        'd41a6fecfa8d381f197f732ba5414257e6bd25835d708bf1563e3fa3bd3f3c47'],
    ['tsl.xsd', 'uri.etsi.org/19612/v2.2.1/ts_119612v020201_201601xsd.xsd',
        '59f814723674bcbbd2c01e2d2ed2e792ed8f01602efaa4f2cbd28e2c788a0e23'],
    ['xml.xsd', 'www.w3.org/2001/xml.xsd',
        '61960fb3131e38022caad5360e2f33a3382578ab3c80cd58bd74320ede61b20c'],
];

function check(name, expected) {
    if (createHash('sha256').update(readFileSync(cwd + name)).digest('hex') !== expected) {
        throw new Error(`SHA-256 mismatch: ${name}`);
    }
}

function download(name, source) {
    execFileSync('curl', ['-fsSL', '--proto', '=https', '--max-time', '90', '-o', name, `https://${source}`], { cwd });
}

const schema = '1910202xmlSchema.xsd';
if (process.argv[2] === 'setup') {
    mkdirSync(cwd, { recursive: true });
    download('schema.zip', 'www.etsi.org/deliver/etsi_ts/119100_119199/11910202/01.04.01_60/ts_11910202v010401p0.zip');
    check('schema.zip', '1369a94af478919041ea2c20c318f78d7691558ed003a559b1ce4d7c92d8f7be');
    execFileSync('unzip', ['-o', 'schema.zip', schema], { cwd });
    for (const [name, source] of imports) download(name, source);
}
check(schema, '8ec8b9361b4e4565ac5a49e1a60274bd2f56c9f0c9f978bbbfa3d33ecc07f0b9');
for (const [name, , digest] of imports) check(name, digest);
writeFileSync(cwd + 'catalog.xml', [
    '<catalog xmlns="urn:oasis:names:tc:entity:xmlns:xml:catalog">',
    ...imports.map(([name, source]) => `    <system systemId="http://${source}" uri="${name}"/>`),
    '</catalog>',
].join('\n'));
