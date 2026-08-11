package handlers

import (
	"bytes"
	"fmt"
	"io"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/klauspost/compress/zstd"
)

// MaxRequestBodyBytes caps both the raw request body and any decoded
// representation before handlers inspect JSON fields. The responses
// websocket reuses it as its per-message read limit so every client-input
// path shares one bound.
const MaxRequestBodyBytes int64 = 32 << 20

// ReadRequestBody reads the incoming request body and decodes supported
// Content-Encoding values before handlers inspect JSON fields.
func ReadRequestBody(c *gin.Context) ([]byte, error) {
	if c == nil || c.Request == nil || c.Request.Body == nil {
		return nil, fmt.Errorf("cannot read nil body")
	}
	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, MaxRequestBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > MaxRequestBodyBytes {
		return nil, fmt.Errorf("request body exceeds %d bytes", MaxRequestBodyBytes)
	}

	encoding := ""
	if c != nil && c.Request != nil {
		encoding = strings.TrimSpace(c.Request.Header.Get("Content-Encoding"))
	}
	if encoding == "" || strings.EqualFold(encoding, "identity") {
		return raw, nil
	}

	decoded, err := decodeRequestBody(raw, encoding)
	if err != nil {
		return nil, err
	}
	return decoded, nil
}

func decodeRequestBody(raw []byte, encoding string) ([]byte, error) {
	parts := strings.Split(encoding, ",")
	body := raw
	for i := len(parts) - 1; i >= 0; i-- {
		enc := strings.ToLower(strings.TrimSpace(parts[i]))
		switch enc {
		case "", "identity":
			continue
		case "zstd":
			decoded, err := decodeZstdRequestBody(body)
			if err != nil {
				return nil, err
			}
			body = decoded
		default:
			return nil, fmt.Errorf("unsupported request content encoding: %s", enc)
		}
	}
	return body, nil
}

func decodeZstdRequestBody(raw []byte) ([]byte, error) {
	// Cap the declared window and total memory at the body cap so a hostile
	// frame (e.g. a 512 MiB window for a tiny body) is rejected before any
	// large allocation, and a bogus frame-content-size cannot preallocate
	// beyond the cap.
	decoder, err := zstd.NewReader(
		bytes.NewReader(raw),
		zstd.WithDecoderMaxWindow(uint64(MaxRequestBodyBytes)),
		zstd.WithDecoderMaxMemory(uint64(MaxRequestBodyBytes)),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create zstd request decoder: %w", err)
	}
	defer decoder.Close()

	decoded, err := io.ReadAll(io.LimitReader(decoder, MaxRequestBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed to decode zstd request body: %w", err)
	}
	if int64(len(decoded)) > MaxRequestBodyBytes {
		return nil, fmt.Errorf("decoded request body exceeds %d bytes", MaxRequestBodyBytes)
	}
	return decoded, nil
}
