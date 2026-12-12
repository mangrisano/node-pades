import { deflateSync, inflateSync } from 'node:zlib';
import { PadesError } from '../errors.js';
import type { VisibleSignatureImage, VisibleSignatureOptions } from '../pades/types.js';
import { applyPngUnfilter, encodeWinAnsiPdfLiteralString } from './encoding.js';
import {
    buildEmbeddedTtfObjects,
    buildEmbeddedUnicodeTtfObjects,
    needsUnicodeCompositeFont,
} from './ttf.js';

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
        throw new PadesError(
            'PDF/A mode (pdfA: true) forbids unembedded standard fonts (Helvetica). ' +
                'Provide a TrueType font in `visible.fontData` or pass `visible.textLines: []` for an image-only signature.',
            { code: 'PDFA_VIOLATION' },
        );
    }

    const flattenAlpha = Boolean(options.flattenAlpha || pdfA);
    const flattenBg = options.backgroundColor ?? [1, 1, 1];

    let imageObjNum: number | undefined;
    if (options.image) {
        const imgResult = buildImageXObject(options.image, allocateObjNum, flattenAlpha, flattenBg, pdfA);
        imageObjNum = imgResult.imageObjNum;
        objects.push(...imgResult.objects);
    }

    // Only emit a /Font object when text is actually drawn (keeps image-only signatures 100% PDF/A-safe)
    let fontObjNum: number | undefined;
    let encodeTextLine: (line: string) => string = encodeWinAnsiPdfLiteralString;
    if (lines.length > 0) {
        if (options.fontData) {
            if (needsUnicodeCompositeFont(lines)) {
                const uniResult = buildEmbeddedUnicodeTtfObjects(
                    options.fontData,
                    lines,
                    allocateObjNum,
                );
                fontObjNum = uniResult.fontObjNum;
                encodeTextLine = uniResult.encodeText;
                objects.push(...uniResult.objects);
            } else {
                const ttfResult = buildEmbeddedTtfObjects(options.fontData, allocateObjNum);
                fontObjNum = ttfResult.fontObjNum;
                objects.push(...ttfResult.objects);
            }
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

    // In PDF/A mode use device-independent /CalRGB (/CS1) so we never emit /DeviceRGB into CMYK/Gray OutputIntent PDFs
    const fillColorOp = (r: number, g: number, b: number): string =>
        pdfA
            ? `/CS1 cs ${r.toFixed(3)} ${g.toFixed(3)} ${b.toFixed(3)} scn`
            : `${r.toFixed(3)} ${g.toFixed(3)} ${b.toFixed(3)} rg`;
    const strokeColorOp = (r: number, g: number, b: number): string =>
        pdfA
            ? `/CS1 CS ${r.toFixed(3)} ${g.toFixed(3)} ${b.toFixed(3)} SCN`
            : `${r.toFixed(3)} ${g.toFixed(3)} ${b.toFixed(3)} RG`;

    const ops: string[] = [];

    // Optional background fill
    if (options.backgroundColor) {
        const [r, g, b] = options.backgroundColor;
        ops.push(`q ${fillColorOp(r, g, b)} 0 0 ${width} ${height} re f Q`);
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
            `q 0.5 w ${strokeColorOp(br, bg, bb)} 0.25 0.25 ${(width - 0.5).toFixed(2)} ${(height - 0.5).toFixed(2)} re S Q`,
        );
    }

    // Text lines
    if (lines.length > 0) {
        const lineHeight = fontSize * 1.3;
        const startY = Math.max(4, height - fontSize - 4);
        ops.push('BT');
        ops.push(`/F1 ${fontSize} Tf`);
        ops.push(fillColorOp(tr, tg, tb));
        ops.push(`${textLeftPadding.toFixed(2)} ${startY.toFixed(2)} Td`);
        ops.push(`${lineHeight.toFixed(2)} TL`);
        for (let i = 0; i < lines.length; i++) {
            const escaped = encodeTextLine(lines[i]!);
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
    if (pdfA && (options.backgroundColor || drawBorder || lines.length > 0)) {
        // sRGB-calibrated device-independent /CalRGB with sRGB-to-XYZ /Matrix (ISO 19005-1/2/3 safe)
        resourceParts.push(
            '/ColorSpace << /CS1 [/CalRGB << /WhitePoint [0.9505 1 1.089] /Gamma [2.2 2.2 2.2] ' +
                '/Matrix [0.4124 0.2126 0.0193 0.3576 0.7152 0.1192 0.1805 0.0722 0.9505] >>] >>',
        );
    }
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

const CAL_RGB_CS =
    '[/CalRGB << /WhitePoint [0.9505 1 1.089] /Gamma [2.2 2.2 2.2] ' +
    '/Matrix [0.4124 0.2126 0.0193 0.3576 0.7152 0.1192 0.1805 0.0722 0.9505] >>]';
const CAL_GRAY_CS = '[/CalGray << /WhitePoint [0.9505 1 1.089] /Gamma 2.2 >>]';

function buildImageXObject(
    image: VisibleSignatureImage,
    allocateObjNum: () => number,
    flattenAlpha = false,
    flattenBg: [number, number, number] = [1, 1, 1],
    pdfA = false,
): { imageObjNum: number; objects: PdfIndirectObject[] } {
    if (image.format === 'jpeg') {
        const { width, height, components } = parseJpegHeader(image.data);
        const colorSpace =
            components === 1
                ? pdfA
                    ? CAL_GRAY_CS
                    : '/DeviceGray'
                : components === 4
                    ? '/DeviceCMYK'
                    : pdfA
                        ? CAL_RGB_CS
                        : '/DeviceRGB';
        // Adobe CMYK JPEGs store inverted channels; /Decode [1 0 1 0 1 0 1 0] prevents inverted colors
        const decodePart = components === 4 ? ' /Decode [1 0 1 0 1 0 1 0]' : '';
        const dict =
            `<< /Type /XObject /Subtype /Image /Width ${width} /Height ${height} ` +
            `/ColorSpace ${colorSpace}${decodePart} /BitsPerComponent 8 /Filter /DCTDecode ` +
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

    // PNG decoding (supports Grayscale, RGB, Indexed Palette, Grayscale+Alpha, RGBA 8-bit)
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

    const imgColorSpace = pdfA
        ? png.colorSpace === '/DeviceGray'
            ? CAL_GRAY_CS
            : CAL_RGB_CS
        : png.colorSpace;
    const imageObjNum = allocateObjNum();
    const imgDict =
        `<< /Type /XObject /Subtype /Image /Width ${png.width} /Height ${png.height} ` +
        `/ColorSpace ${imgColorSpace} /BitsPerComponent 8 /Filter /FlateDecode` +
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
    while (pos + 1 < buf.length) {
        if (buf[pos] !== 0xff) {
            pos++;
            continue;
        }
        // Skip 0xFF fill bytes before the marker byte
        while (pos < buf.length && buf[pos] === 0xff) {
            pos++;
        }
        if (pos >= buf.length) break;
        const marker = buf[pos++]!;
        // Standalone markers without a length field (TEM, RST0..RST7, SOI, EOI)
        if (marker === 0x00 || marker === 0x01 || marker === 0xd8 || marker === 0xd9 || (marker >= 0xd0 && marker <= 0xd7)) {
            continue;
        }
        if (pos + 2 > buf.length) break;
        const segLen = buf.readUInt16BE(pos);
        if (segLen < 2 || pos + segLen > buf.length) break;
        if (marker === 0xc0 || marker === 0xc1 || marker === 0xc2) {
            if (pos + 8 > buf.length) break;
            const height = buf.readUInt16BE(pos + 3);
            const width = buf.readUInt16BE(pos + 5);
            const components = buf[pos + 7]!;
            return { width, height, components };
        }
        pos += segLen;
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
    let palette: Buffer | undefined;
    let trns: Buffer | undefined;
    const idatChunks: Buffer[] = [];

    let pos = 8;
    while (pos + 12 <= buf.length) {
        const len = buf.readUInt32BE(pos);
        if (pos + 12 + len > buf.length) {
            throw new Error('Truncated PNG chunk');
        }
        const type = buf.subarray(pos + 4, pos + 8).toString('ascii');
        const data = buf.subarray(pos + 8, pos + 8 + len);
        if (type === 'IHDR') {
            if (data.length !== 13) {
                throw new Error(`Invalid PNG IHDR length: ${data.length}`);
            }
            width = data.readUInt32BE(0);
            height = data.readUInt32BE(4);
            bitDepth = data[8]!;
            colorType = data[9]!;
            interlaceMethod = data[12] ?? 0;
        } else if (type === 'PLTE') {
            palette = data;
        } else if (type === 'tRNS') {
            trns = data;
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

    const channels =
        colorType === 0 ? 1 : colorType === 2 ? 3 : colorType === 3 ? 1 : colorType === 4 ? 2 : colorType === 6 ? 4 : 0;
    if (channels === 0) {
        throw new Error(`Unsupported PNG color type ${colorType}; use RGB, RGBA, Indexed Palette, Grayscale, or Grayscale+Alpha`);
    }

    const inflated = inflateSync(Buffer.concat(idatChunks), {
        maxOutputLength: MAX_PNG_INFLATE_BYTES,
    });
    const rawPixels = applyPngUnfilter(inflated, width * channels, channels);
    if (rawPixels.length < width * height * channels) {
        throw new Error('Truncated PNG pixel data');
    }

    const pixelCount = width * height;
    const bgBytes = [
        Math.round(flattenBg[0] * 255),
        Math.round(flattenBg[1] * 255),
        Math.round(flattenBg[2] * 255),
    ];
    const bgLuma = Math.round(0.299 * bgBytes[0]! + 0.587 * bgBytes[1]! + 0.114 * bgBytes[2]!);

    // Indexed Palette PNG (colorType 3) with optional tRNS alpha table
    if (colorType === 3) {
        if (!palette || palette.length < 3) {
            throw new Error('Indexed PNG is missing PLTE palette chunk');
        }
        const rgbBuf = Buffer.alloc(pixelCount * 3);
        const hasAlpha = Boolean(trns && trns.length > 0);
        const alphaBuf = hasAlpha && !flattenAlpha ? Buffer.alloc(pixelCount) : undefined;
        for (let i = 0; i < pixelCount; i++) {
            const idx = rawPixels[i]!;
            const pOff = idx * 3;
            const r = pOff + 2 < palette.length ? palette[pOff]! : 0;
            const g = pOff + 2 < palette.length ? palette[pOff + 1]! : 0;
            const b = pOff + 2 < palette.length ? palette[pOff + 2]! : 0;
            const alpha = hasAlpha ? (idx < trns!.length ? trns![idx]! : 255) : 255;
            const dst = i * 3;
            if (hasAlpha && flattenAlpha) {
                const a = alpha / 255;
                rgbBuf[dst] = Math.round(r * a + bgBytes[0]! * (1 - a));
                rgbBuf[dst + 1] = Math.round(g * a + bgBytes[1]! * (1 - a));
                rgbBuf[dst + 2] = Math.round(b * a + bgBytes[2]! * (1 - a));
            } else {
                rgbBuf[dst] = r;
                rgbBuf[dst + 1] = g;
                rgbBuf[dst + 2] = b;
                if (alphaBuf) alphaBuf[i] = alpha;
            }
        }
        return {
            width,
            height,
            colorSpace: '/DeviceRGB',
            rgbCompressed: deflateSync(rgbBuf),
            alphaCompressed: alphaBuf ? deflateSync(alphaBuf) : undefined,
        };
    }

    if (colorType === 0 || colorType === 2) {
        // Optional single-color tRNS transparency for Grayscale (0) or RGB (2)
        if (trns && ((colorType === 0 && trns.length >= 2) || (colorType === 2 && trns.length >= 6))) {
            const colorBuf = Buffer.alloc(pixelCount * channels);
            const alphaBuf = flattenAlpha ? undefined : Buffer.alloc(pixelCount);
            const trnsGray = colorType === 0 ? trns.readUInt16BE(0) & 0xff : -1;
            const trnsR = colorType === 2 ? trns.readUInt16BE(0) & 0xff : -1;
            const trnsG = colorType === 2 ? trns.readUInt16BE(2) & 0xff : -1;
            const trnsB = colorType === 2 ? trns.readUInt16BE(4) & 0xff : -1;
            for (let i = 0; i < pixelCount; i++) {
                const off = i * channels;
                const isTransparent =
                    colorType === 0
                        ? rawPixels[off] === trnsGray
                        : rawPixels[off] === trnsR && rawPixels[off + 1] === trnsG && rawPixels[off + 2] === trnsB;
                if (flattenAlpha && isTransparent) {
                    for (let c = 0; c < channels; c++) {
                        colorBuf[off + c] = channels === 1 ? bgLuma : bgBytes[c]!;
                    }
                } else {
                    for (let c = 0; c < channels; c++) {
                        colorBuf[off + c] = rawPixels[off + c]!;
                    }
                    if (alphaBuf) alphaBuf[i] = isTransparent ? 0 : 255;
                }
            }
            return {
                width,
                height,
                colorSpace: colorType === 0 ? '/DeviceGray' : '/DeviceRGB',
                rgbCompressed: deflateSync(colorBuf),
                alphaCompressed: alphaBuf ? deflateSync(alphaBuf) : undefined,
            };
        }
        return {
            width,
            height,
            colorSpace: colorType === 0 ? '/DeviceGray' : '/DeviceRGB',
            rgbCompressed: deflateSync(rawPixels),
        };
    }

    // Separate alpha channel (or flatten onto opaque background for PDF/A-1b compatibility)
    const colorChannels = channels - 1;
    const colorBuf = Buffer.alloc(pixelCount * colorChannels);
    const alphaBuf = flattenAlpha ? undefined : Buffer.alloc(pixelCount);

    for (let i = 0; i < pixelCount; i++) {
        const src = i * channels;
        const dst = i * colorChannels;
        const alpha = rawPixels[src + colorChannels]!;
        if (flattenAlpha) {
            const a = alpha / 255;
            for (let c = 0; c < colorChannels; c++) {
                const bgVal = colorChannels === 1 ? bgLuma : bgBytes[c]!;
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
