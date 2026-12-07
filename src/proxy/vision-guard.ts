import crypto from "node:crypto";

export interface ImageInspectResult {
  cleanBuffer: Buffer;
  strippedBytes: number;
  width?: number;
  height?: number;
  sha256: string;
}

export interface VisionGuardCounters {
  images_scanned: number;
  images_deduped: number;
  exif_bytes_stripped: number;
  oversized_images: number;
}

const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const PNG_STRIP_CHUNKS = new Set(["eXIf", "tEXt", "zTXt", "iTXt", "tIME", "pHYs"]);

/**
 * Strips ancillary EXIF/XMP/metadata chunks from PNG buffers without altering pixel data.
 */
export function stripPngMetadata(buf: Buffer): {
  clean: Buffer;
  stripped: number;
  width?: number;
  height?: number;
} {
  if (buf.length < 24 || !buf.subarray(0, 8).equals(PNG_SIG)) {
    return { clean: buf, stripped: 0 };
  }

  const kept: Buffer[] = [buf.subarray(0, 8)];
  let offset = 8;
  let stripped = 0;
  let width: number | undefined;
  let height: number | undefined;

  while (offset + 12 <= buf.length) {
    const len = buf.readUInt32BE(offset);
    const type = buf.subarray(offset + 4, offset + 8).toString("ascii");
    const totalLen = 12 + len;
    if (offset + totalLen > buf.length) {
      return { clean: buf, stripped: 0 };
    }
    if (type === "IHDR" && len >= 8) {
      width = buf.readUInt32BE(offset + 8);
      height = buf.readUInt32BE(offset + 12);
    }
    if (PNG_STRIP_CHUNKS.has(type)) {
      stripped += totalLen;
    } else {
      kept.push(buf.subarray(offset, offset + totalLen));
    }
    offset += totalLen;
    if (type === "IEND") break;
  }

  return {
    clean: stripped > 0 ? Buffer.concat(kept) : buf,
    stripped,
    width,
    height,
  };
}

/**
 * Strips JPEG APP1 (EXIF/XMP), APP2-APP15, and COM (0xFE) segments while preserving image frames.
 */
export function stripJpegMetadata(buf: Buffer): {
  clean: Buffer;
  stripped: number;
  width?: number;
  height?: number;
} {
  if (buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8) {
    return { clean: buf, stripped: 0 };
  }

  const kept: Buffer[] = [buf.subarray(0, 2)];
  let offset = 2;
  let stripped = 0;
  let width: number | undefined;
  let height: number | undefined;

  while (offset + 1 < buf.length) {
    if (buf[offset] !== 0xff) break;
    const marker = buf[offset + 1];
    if (marker === 0xd9 || marker === 0xda) {
      // EOI or SOS (Start of Scan: entropy-coded data follows to end)
      kept.push(buf.subarray(offset));
      offset = buf.length;
      break;
    }
    if (marker === 0x00 || (marker >= 0xd0 && marker <= 0xd7)) {
      kept.push(buf.subarray(offset, offset + 2));
      offset += 2;
      continue;
    }
    if (offset + 4 > buf.length) break;
    const segLen = buf.readUInt16BE(offset + 2);
    if (segLen < 2 || offset + 2 + segLen > buf.length) {
      return { clean: buf, stripped: 0 };
    }

    if ((marker === 0xc0 || marker === 0xc2) && segLen >= 7) {
      height = buf.readUInt16BE(offset + 5);
      width = buf.readUInt16BE(offset + 7);
    }

    const totalSeg = 2 + segLen;
    // Strip APP1 (0xE1 EXIF/XMP)..APP15 (0xEF) and COM (0xFE); retain APP0 (JFIF)
    if ((marker >= 0xe1 && marker <= 0xef) || marker === 0xfe) {
      stripped += totalSeg;
    } else {
      kept.push(buf.subarray(offset, offset + totalSeg));
    }
    offset += totalSeg;
  }

  return {
    clean: stripped > 0 ? Buffer.concat(kept) : buf,
    stripped,
    width,
    height,
  };
}

export function sanitizeBase64Image(rawBase64: string, mediaType: string): ImageInspectResult {
  const buf = Buffer.from(rawBase64, "base64");
  const lowerType = mediaType.toLowerCase();
  const inspected =
    lowerType.includes("png") || (buf.length >= 8 && buf.subarray(0, 8).equals(PNG_SIG))
      ? stripPngMetadata(buf)
      : stripJpegMetadata(buf);

  const sha256 = crypto.createHash("sha256").update(inspected.clean).digest("hex");
  return {
    cleanBuffer: inspected.clean,
    strippedBytes: inspected.stripped,
    width: inspected.width,
    height: inspected.height,
    sha256,
  };
}

/**
 * Guards Anthropic (`image`) and OpenAI (`image_url`) content blocks inside `messages[]`:
 * - Strips EXIF/XMP/PNG ancillary metadata before upload
 * - SHA-256 deduplicates identical frames across messages/turns
 * - Flags oversized (>1920px or >1.5MB) captures
 */
export function guardVisionContentPart(
  partRec: Record<string, unknown>,
  msgIndex: number,
  seenHashes: Map<string, number>,
  counters: VisionGuardCounters,
): Record<string, unknown> {
  // Anthropic format: { type: "image", source: { type: "base64", media_type, data } }
  if (partRec.type === "image" && partRec.source && typeof partRec.source === "object") {
    const src = partRec.source as Record<string, unknown>;
    if (src.type === "base64" && typeof src.data === "string") {
      counters.images_scanned += 1;
      const mediaType = typeof src.media_type === "string" ? src.media_type : "image/png";
      const res = sanitizeBase64Image(src.data, mediaType);
      counters.exif_bytes_stripped += res.strippedBytes;
      if (res.strippedBytes > 0) {
        src.data = res.cleanBuffer.toString("base64");
      }
      if (
        (res.width && res.width > 1920) ||
        (res.height && res.height > 1920) ||
        res.cleanBuffer.length > 1_500_000
      ) {
        counters.oversized_images += 1;
      }

      const firstSeen = seenHashes.get(res.sha256);
      if (firstSeen !== undefined) {
        counters.images_deduped += 1;
        const kb = Math.max(1, Math.round(res.cleanBuffer.length / 1024));
        const dims = res.width && res.height ? `, ${res.width}x${res.height}` : "";
        return {
          type: "text",
          text: `[ctxguard vision-guard: duplicate screenshot sha256:${res.sha256.slice(0, 12)} (${kb}KB${dims}) already sent in turn/msg #${firstSeen + 1} — omitted]`,
        };
      }
      seenHashes.set(res.sha256, msgIndex);
    }
    return partRec;
  }

  // OpenAI format: { type: "image_url", image_url: { url: "data:image/...;base64,..." } }
  if (partRec.type === "image_url" && partRec.image_url && typeof partRec.image_url === "object") {
    const imgUrl = partRec.image_url as Record<string, unknown>;
    if (typeof imgUrl.url === "string") {
      const m = /^data:(image\/[a-zA-Z0-9+.-]+);base64,(.+)$/s.exec(imgUrl.url);
      if (m) {
        counters.images_scanned += 1;
        const mediaType = m[1];
        const res = sanitizeBase64Image(m[2], mediaType);
        counters.exif_bytes_stripped += res.strippedBytes;
        if (res.strippedBytes > 0) {
          imgUrl.url = `data:${mediaType};base64,${res.cleanBuffer.toString("base64")}`;
        }
        if (
          (res.width && res.width > 1920) ||
          (res.height && res.height > 1920) ||
          res.cleanBuffer.length > 1_500_000
        ) {
          counters.oversized_images += 1;
        }

        const firstSeen = seenHashes.get(res.sha256);
        if (firstSeen !== undefined) {
          counters.images_deduped += 1;
          const kb = Math.max(1, Math.round(res.cleanBuffer.length / 1024));
          const dims = res.width && res.height ? `, ${res.width}x${res.height}` : "";
          return {
            type: "text",
            text: `[ctxguard vision-guard: duplicate screenshot sha256:${res.sha256.slice(0, 12)} (${kb}KB${dims}) already sent in turn/msg #${firstSeen + 1} — omitted]`,
          };
        }
        seenHashes.set(res.sha256, msgIndex);
      }
    }
  }

  return partRec;
}
