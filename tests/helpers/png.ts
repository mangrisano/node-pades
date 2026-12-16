import { deflateSync } from 'node:zlib';

/** Builds a valid 2x2 RGBA 8-bit PNG in memory for visible signature image testing. */
export function createTinyRgbaPng(): Buffer {
    const crcTable = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
        let c = n;
        for (let k = 0; k < 8; k++) {
            c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
        }
        crcTable[n] = c >>> 0;
    }
    const crc32 = (buf: Buffer): number => {
        let c = 0xffffffff;
        for (let i = 0; i < buf.length; i++) {
            c = crcTable[(c ^ buf[i]!) & 0xff]! ^ (c >>> 8);
        }
        return (c ^ 0xffffffff) >>> 0;
    };
    const chunk = (type: string, data: Buffer): Buffer => {
        const typeBuf = Buffer.from(type, 'ascii');
        const lenBuf = Buffer.alloc(4);
        lenBuf.writeUInt32BE(data.length, 0);
        const crcBuf = Buffer.alloc(4);
        crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
        return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
    };

    const ihdr = Buffer.alloc(13);
    ihdr.writeUInt32BE(2, 0); // width = 2
    ihdr.writeUInt32BE(2, 4); // height = 2
    ihdr[8] = 8; // bit depth
    ihdr[9] = 6; // color type RGBA

    // 2 rows, each with filter byte 0 + 2 RGBA pixels (8 bytes)
    const raw = Buffer.from([
        0, 0, 102, 204, 255, 0, 102, 204, 255,
        0, 0, 102, 204, 200, 0, 102, 204, 200,
    ]);
    const idat = deflateSync(raw);

    return Buffer.concat([
        Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
        chunk('IHDR', ihdr),
        chunk('IDAT', idat),
        chunk('IEND', Buffer.alloc(0)),
    ]);
}
