package align

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

var pngSignature = []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a}

func stripPNGMetadata(raw []byte) (clean []byte, stripped int, width, height uint32) {
	if len(raw) < 24 || !bytes.Equal(raw[:8], pngSignature) {
		return raw, 0, 0, 0
	}
	var out bytes.Buffer
	out.Write(raw[:8])
	offset := 8
	for offset+12 <= len(raw) {
		length := int(binary.BigEndian.Uint32(raw[offset : offset+4]))
		chunkType := string(raw[offset+4 : offset+8])
		total := 12 + length
		if length < 0 || offset+total > len(raw) {
			return raw, 0, 0, 0
		}
		if chunkType == "IHDR" && length >= 8 {
			width = binary.BigEndian.Uint32(raw[offset+8 : offset+12])
			height = binary.BigEndian.Uint32(raw[offset+12 : offset+16])
		}
		switch chunkType {
		case "eXIf", "tEXt", "zTXt", "iTXt", "tIME", "pHYs":
			stripped += total
		default:
			out.Write(raw[offset : offset+total])
		}
		offset += total
		if chunkType == "IEND" {
			break
		}
	}
	if stripped > 0 {
		return out.Bytes(), stripped, width, height
	}
	return raw, 0, width, height
}

func stripJPEGMetadata(raw []byte) (clean []byte, stripped int, width, height uint32) {
	if len(raw) < 4 || raw[0] != 0xff || raw[1] != 0xd8 {
		return raw, 0, 0, 0
	}
	var out bytes.Buffer
	out.Write(raw[:2])
	offset := 2
	for offset+1 < len(raw) {
		if raw[offset] != 0xff {
			break
		}
		marker := raw[offset+1]
		if marker == 0xd9 || marker == 0xda {
			out.Write(raw[offset:])
			break
		}
		if marker == 0x00 || (marker >= 0xd0 && marker <= 0xd7) {
			out.Write(raw[offset : offset+2])
			offset += 2
			continue
		}
		if offset+4 > len(raw) {
			break
		}
		segLen := int(binary.BigEndian.Uint16(raw[offset+2 : offset+4]))
		if segLen < 2 || offset+2+segLen > len(raw) {
			return raw, 0, 0, 0
		}
		if (marker == 0xc0 || marker == 0xc2) && segLen >= 7 {
			height = uint32(binary.BigEndian.Uint16(raw[offset+5 : offset+7]))
			width = uint32(binary.BigEndian.Uint16(raw[offset+7 : offset+9]))
		}
		total := 2 + segLen
		if (marker >= 0xe1 && marker <= 0xef) || marker == 0xfe {
			stripped += total
		} else {
			out.Write(raw[offset : offset+total])
		}
		offset += total
	}
	if stripped > 0 {
		return out.Bytes(), stripped, width, height
	}
	return raw, 0, width, height
}

// GuardImagePart strips metadata, checks oversized bounds, and deduplicates duplicate screenshots via SHA-256.
func GuardImagePart(part map[string]any, msgIdx int, seen map[string]int, stats *PayloadStats) map[string]any {
	partType, _ := part["type"].(string)
	var b64 string
	var mediaType string
	var assignBack func(string)

	if partType == "image" {
		if src, ok := part["source"].(map[string]any); ok && src["type"] == "base64" {
			b64, _ = src["data"].(string)
			mediaType, _ = src["media_type"].(string)
			assignBack = func(clean string) { src["data"] = clean }
		}
	} else if partType == "image_url" {
		if imgUrl, ok := part["image_url"].(map[string]any); ok {
			if rawUrl, ok := imgUrl["url"].(string); ok && strings.HasPrefix(rawUrl, "data:image/") {
				if comma := strings.Index(rawUrl, ";base64,"); comma > 5 {
					mediaType = rawUrl[5:comma]
					b64 = rawUrl[comma+8:]
					assignBack = func(clean string) {
						imgUrl["url"] = fmt.Sprintf("data:%s;base64,%s", mediaType, clean)
					}
				}
			}
		}
	}

	if b64 == "" || assignBack == nil {
		return part
	}
	rawBytes, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return part
	}

	var clean []byte
	var stripped int
	var w, h uint32
	if strings.Contains(strings.ToLower(mediaType), "png") || (len(rawBytes) >= 8 && bytes.Equal(rawBytes[:8], pngSignature)) {
		clean, stripped, w, h = stripPNGMetadata(rawBytes)
	} else {
		clean, stripped, w, h = stripJPEGMetadata(rawBytes)
	}
	stats.ImagesScanned++
	stats.ExifBytesStripped += stripped
	if stripped > 0 {
		assignBack(base64.StdEncoding.EncodeToString(clean))
	}
	if w > 1920 || h > 1920 || len(clean) > 1_500_000 {
		stats.OversizedImages++
	}

	sum := sha256.Sum256(clean)
	hashHex := hex.EncodeToString(sum[:])
	if prevIdx, exists := seen[hashHex]; exists {
		stats.ImagesDeduped++
		kb := len(clean) / 1024
		if kb < 1 {
			kb = 1
		}
		dims := ""
		if w > 0 && h > 0 {
			dims = fmt.Sprintf(", %dx%d", w, h)
		}
		return map[string]any{
			"type": "text",
			"text": fmt.Sprintf("[ctxguard vision-guard: duplicate screenshot sha256:%s (%dKB%s) already sent in msg #%d — omitted]", hashHex[:12], kb, dims, prevIdx+1),
		}
	}
	seen[hashHex] = msgIdx
	return part
}
