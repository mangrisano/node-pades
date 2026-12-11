import { deflateSync, inflateSync } from 'node:zlib';
import type { VisibleSignatureImage, VisibleSignatureOptions } from '../pades/types.js';
import { applyPngUnfilter, encodeWinAnsiPdfLiteralString } from './encoding.js';
import { buildEmbeddedTtfObjects } from './ttf.js';

const MAX_PNG_INFLATE_BYTES = 50 * 1024 * 1024; // 50 MiB zip-bomb protection

export interface PdfIndirectObject {
    objNum: number;
    content: Buffer;
}

export interface AppearanceBuildResult {
    /** Object number of the Form XObject (/AP /N) */
    appearanceObjNum: number;
    /** All indirect PDF objects to append in the incremental update */
    objects: PdfIndirectObject[];
}

/**
 * Builds an empty Form XObject (/AP /N) for invisible signature widgets (required by PDF/A ISO 19005).
 */
export function buildEmptyAppearance(allocateObjNum: () => number): AppearanceBuildResult {
    const appearanceObjNum = allocateObjNum();
    return {
        appearanceObjNum,
        objects: [
            {
                objNum: appearanceObjNum,
                content: Buffer.from(
                    '<< /Type /XObject /Subtype /Form /FormType 1 /BBox [0 0 0 0] /Resources << >> /Length 0 >>\nstream\n\nendstream',
                    'latin1',
                ),
            },
        ],
    };
}

/**
 * Builds the PDF Form XObject (/AP /N) and optional Image XObject(s) for a visible signature.
 */
export function buildVisibleSignatureAppearance(
    options: VisibleSignatureOptions,
    allocateObjNum: () => number,
    defaultTextLines: string[],
    pdfA = false,
    pageRotate = 0,
): AppearanceBuildResult {
    const [, , width, height] = options.rect;
    const objects: PdfIndirectObject[] = [];
    const lines = options.textLines !== undefined ? options.textLines : defaultTextLines;

    if (pdfA && lines.length > 0 && !options.fontData) {
        throw new Error(
            'PDF/A mode (pdfA: true) forbids unembedded standard fonts (Helvetica). ' +
                'Provide a TrueType font in `visible.fontData` or pass `visible.textLines: []` for an image-only signature.',
        );
    }

    const flattenAlpha = Boolean(options.flattenAlpha || pdfA);
    const flattenBg = options.backgroundColor ?? [1, 1, 1];

    let imageObjNum: number | undefined;
    if (options.image) {
        const imgResult = buildImageXObject(options.image, allocateObjNum, flattenAlpha, flattenBg);
        imageObjNum = imgResult.imageObjNum;
        objects.push(...imgResult.objects);
    }

    // Only emit a /Font object when text is actually drawn (keeps image-only signatures 100% PDF/A-safe)
    let fontObjNum: number | undefined;
    if (lines.length > 0) {
        if (options.fontData) {
            const ttfResult = buildEmbeddedTtfObjects(options.fontData, allocateObjNum);
            fontObjNum = ttfResult.fontObjNum;
            objects.push(...ttfResult.objects);
        } else {
            fontObjNum = allocateObjNum();
            objects.push({
                objNum: fontObjNum,
                content: Buffer.from(
                    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
                    'latin1',
                ),
            });
        }
    }

    const fontSize = options.fontSize ?? 9;
    const drawBorder = options.border !== false;
    const [br, bg, bb] = options.borderColor ?? [0.4, 0.4, 0.4];
    const [tr, tg, tb] = options.textColor ?? [0.1, 0.1, 0.1];
    const imageFit = options.imageFit ?? 'left';

    const ops: string[] = [];

    // Optional background fill
    if (options.backgroundColor) {
        const [r, g, b] = options.backgroundColor;
        ops.push(`q ${r.toFixed(3)} ${g.toFixed(3)} ${b.toFixed(3)} rg 0 0 ${width} ${height} re f Q`);
    }

    // Optional image
    let textLeftPadding = 6;
    if (imageObjNum !== undefined) {
        if (imageFit === 'fill' || imageFit === 'background' || lines.length === 0) {
            ops.push(`q ${width.toFixed(2)} 0 0 ${height.toFixed(2)} 0 0 cm /Im1 Do Q`);
        } else {
            const imgW = Math.min(width * 0.35, height - 6);
            const imgH = height - 6;
            ops.push(`q ${imgW.toFixed(2)} 0 0 ${imgH.toFixed(2)} 3 3 cm /Im1 Do Q`);
            textLeftPadding = imgW + 8;
        }
    }

    // Optional border (drawn on top of background/image)
    if (drawBorder) {
        ops.push(
            `q 0.5 w ${br.toFixed(3)} ${bg.toFixed(3)} ${bb.toFixed(3)} RG 0.25 0.25 ${(width - 0.5).toFixed(2)} ${(height - 0.5).toFixed(2)} re S Q`,
        );
    }

    // Text lines
    if (lines.length > 0) {
        const lineHeight = fontSize * 1.3;
        const startY = Math.max(4, height - fontSize - 4);
        ops.push('BT');
        ops.push(`/F1 ${fontSize} Tf`);
        ops.push(`${tr.toFixed(3)} ${tg.toFixed(3)} ${tb.toFixed(3)} rg`);
        ops.push(`${textLeftPadding.toFixed(2)} ${startY.toFixed(2)} Td`);
        ops.push(`${lineHeight.toFixed(2)} TL`);
        for (let i = 0; i < lines.length; i++) {
            const escaped = encodeWinAnsiPdfLiteralString(lines[i]!);
            if (i === 0) {
                ops.push(`${escaped} Tj`);
            } else {
                ops.push(`T* ${escaped} Tj`);
            }
        }
        ops.push('ET');
    }

    const streamBytes = Buffer.from(ops.join('\n') + '\n', 'latin1');
    const resourceParts: string[] = [];
    if (fontObjNum !== undefined) {
        resourceParts.push(`/Font << /F1 ${fontObjNum} 0 R >>`);
    }
    if (imageObjNum !== undefined) {
        resourceParts.push(`/XObject << /Im1 ${imageObjNum} 0 R >>`);
    }
    // Counter-rotate Form XObject /Matrix when placed on a rotated page (/Rotate 90/180/270)
    let matrixPart = '';
    if (pageRotate === 90) {
        matrixPart = `/Matrix [0 1 -1 0 ${height} 0] `;
    } else if (pageRotate === 180) {
        matrixPart = `/Matrix [-1 0 0 -1 ${width} ${height}] `;
    } else if (pageRotate === 270) {
        matrixPart = `/Matrix [0 -1 1 0 0 ${width}] `;
    }

    const formDict =
        `<< /Type /XObject /Subtype /Form /FormType 1 ` +
        `/BBox [0 0 ${width} ${height}] ` +
        matrixPart +
        `/Resources << ${resourceParts.join(' ')} >> ` +
        `/Length ${streamBytes.length} >>`;

    const appearanceObjNum = allocateObjNum();
    objects.push({
        objNum: appearanceObjNum,
        content: Buffer.concat([
            Buffer.from(`${formDict}\nstream\n`, 'latin1'),
            streamBytes,
            Buffer.from('\nendstream', 'latin1'),
        ]),
    });

    return { appearanceObjNum, objects };
}

function buildImageXObject(
    image: VisibleSignatureImage,
    allocateObjNum: () => number,
    flattenAlpha = false,
    flattenBg: [number, number, number] = [1, 1, 1],
): { imageObjNum: number; objects: PdfIndirectObject[] } {
    if (image.format === 'jpeg') {
        const { width, height, components } = parseJpegHeader(image.data);
        const colorSpace =
            components === 1 ? '/DeviceGray' : components === 4 ? '/DeviceCMYK' : '/DeviceRGB';
        const dict =
            `<< /Type /XObject /Subtype /Image /Width ${width} /Height ${height} ` +
            `/ColorSpace ${colorSpace} /BitsPerComponent 8 /Filter /DCTDecode ` +
            `/Length ${image.data.length} >>`;
        const imageObjNum = allocateObjNum();
        return {
            imageObjNum,
            objects: [
                {
                    objNum: imageObjNum,
                    content: Buffer.concat([
                        Buffer.from(`${dict}\nstream\n`, 'latin1'),
                        image.data,
                        Buffer.from('\nendstream', 'latin1'),
                    ]),
                },
            ],
        };
    }

    // PNG decoding (supports Grayscale, RGB, Grayscale+Alpha, RGBA 8-bit)
    const png = decodePngForPdf(image.data, flattenAlpha, flattenBg);
    const objects: PdfIndirectObject[] = [];
    let smaskRefStr = '';

    if (png.alphaCompressed) {
        const smaskObjNum = allocateObjNum();
        const smaskDict =
            `<< /Type /XObject /Subtype /Image /Width ${png.width} /Height ${png.height} ` +
            `/ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode ` +
            `/Length ${png.alphaCompressed.length} >>`;
        objects.push({
            objNum: smaskObjNum,
            content: Buffer.concat([
                Buffer.from(`${smaskDict}\nstream\n`, 'latin1'),
                png.alphaCompressed,
                Buffer.from('\nendstream', 'latin1'),
            ]),
        });
        smaskRefStr = ` /SMask ${smaskObjNum} 0 R`;
    }

    const imageObjNum = allocateObjNum();
    const imgDict =
        `<< /Type /XObject /Subtype /Image /Width ${png.width} /Height ${png.height} ` +
        `/ColorSpace ${png.colorSpace} /BitsPerComponent 8 /Filter /FlateDecode` +
        `${smaskRefStr} /Length ${png.rgbCompressed.length} >>`;
    objects.push({
        objNum: imageObjNum,
        content: Buffer.concat([
            Buffer.from(`${imgDict}\nstream\n`, 'latin1'),
            png.rgbCompressed,
            Buffer.from('\nendstream', 'latin1'),
        ]),
    });

    return { imageObjNum, objects };
}

function parseJpegHeader(buf: Buffer): { width: number; height: number; components: number } {
    if (buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8) {
        throw new Error('Invalid JPEG image data');
    }
    let pos = 2;
    while (pos + 9 < buf.length) {
        if (buf[pos] !== 0xff) {
            pos++;
            continue;
        }
        const marker = buf[pos + 1]!;
        if (marker === 0xc0 || marker === 0xc1 || marker === 0xc2) {
            const height = buf.readUInt16BE(pos + 5);
            const width = buf.readUInt16BE(pos + 7);
            const components = buf[pos + 9]!;
            return { width, height, components };
        }
        const segLen = buf.readUInt16BE(pos + 2);
        pos += 2 + segLen;
    }
    throw new Error('Could not parse JPEG SOF dimensions');
}

function decodePngForPdf(
    buf: Buffer,
    flattenAlpha = false,
    flattenBg: [number, number, number] = [1, 1, 1],
): {
    width: number;
    height: number;
    colorSpace: '/DeviceRGB' | '/DeviceGray';
    rgbCompressed: Buffer;
    alphaCompressed?: Buffer;
} {
    const pngSig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
    if (buf.length < 33 || !buf.subarray(0, 8).equals(pngSig)) {
        throw new Error('Invalid PNG image data');
    }

    let width = 0;
    let height = 0;
    let bitDepth = 8;
    let colorType = 2;
    let interlaceMethod = 0;
    const idatChunks: Buffer[] = [];

    let pos = 8;
    while (pos + 8 <= buf.length) {
        const len = buf.readUInt32BE(pos);
        const type = buf.subarray(pos + 4, pos + 8).toString('ascii');
        const data = buf.subarray(pos + 8, pos + 8 + len);
        if (type === 'IHDR') {
            width = data.readUInt32BE(0);
            height = data.readUInt32BE(4);
            bitDepth = data[8]!;
            colorType = data[9]!;
            interlaceMethod = data[12] ?? 0;
        } else if (type === 'IDAT') {
            idatChunks.push(data);
        } else if (type === 'IEND') {
            break;
        }
        pos += 12 + len;
    }

    if (bitDepth !== 8) {
        throw new Error(`Unsupported PNG bit depth ${bitDepth}; only 8-bit PNG is supported`);
    }
    if (interlaceMethod !== 0) {
        throw new Error(`Unsupported interlaced PNG (interlace method ${interlaceMethod}); use non-interlaced PNG`);
    }
    if (width === 0 || height === 0 || width > 16384 || height > 16384 || width * height > 64_000_000) {
        throw new Error(`Invalid or excessive PNG dimensions (${width}x${height})`);
    }

    const channels = colorType === 0 ? 1 : colorType === 2 ? 3 : colorType === 4 ? 2 : colorType === 6 ? 4 : 0;
    if (channels === 0) {
        throw new Error(`Unsupported PNG color type ${colorType}; use RGB, RGBA, Grayscale, or Grayscale+Alpha`);
    }

    const inflated = inflateSync(Buffer.concat(idatChunks), {
        maxOutputLength: MAX_PNG_INFLATE_BYTES,
    });
    const rawPixels = applyPngUnfilter(inflated, width * channels, channels);

    if (colorType === 0 || colorType === 2) {
        return {
            width,
            height,
            colorSpace: colorType === 0 ? '/DeviceGray' : '/DeviceRGB',
            rgbCompressed: deflateSync(rawPixels),
        };
    }

    // Separate alpha channel (or flatten onto opaque background for PDF/A-1b compatibility)
    const colorChannels = channels - 1;
    const pixelCount = width * height;
    const colorBuf = Buffer.alloc(pixelCount * colorChannels);
    const alphaBuf = flattenAlpha ? undefined : Buffer.alloc(pixelCount);

    const bgBytes = [
        Math.round(flattenBg[0] * 255),
        Math.round(flattenBg[1] * 255),
        Math.round(flattenBg[2] * 255),
    ];

    for (let i = 0; i < pixelCount; i++) {
        const src = i * channels;
        const dst = i * colorChannels;
        const alpha = rawPixels[src + colorChannels]!;
        if (flattenAlpha) {
            const a = alpha / 255;
            for (let c = 0; c < colorChannels; c++) {
                const bgVal = colorChannels === 1 ? bgBytes[0]! : bgBytes[c]!;
                colorBuf[dst + c] = Math.round(rawPixels[src + c]! * a + bgVal * (1 - a));
            }
        } else {
            for (let c = 0; c < colorChannels; c++) {
                colorBuf[dst + c] = rawPixels[src + c]!;
            }
            alphaBuf![i] = alpha;
        }
    }

    return {
        width,
        height,
        colorSpace: colorType === 4 ? '/DeviceGray' : '/DeviceRGB',
        rgbCompressed: deflateSync(colorBuf),
        alphaCompressed: alphaBuf ? deflateSync(alphaBuf) : undefined,
    };
}
