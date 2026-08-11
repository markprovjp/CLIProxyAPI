package handlers

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/klauspost/compress/zstd"
)

func readRequestBodyFromTestRequest(t *testing.T, body []byte, encoding string) ([]byte, error) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if encoding != "" {
		req.Header.Set("Content-Encoding", encoding)
	}
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = req
	return ReadRequestBody(c)
}

func zstdEncodeTestBody(t *testing.T, payload []byte) []byte {
	t.Helper()
	var compressed bytes.Buffer
	encoder, err := zstd.NewWriter(&compressed)
	if err != nil {
		t.Fatalf("zstd.NewWriter: %v", err)
	}
	if _, errWrite := encoder.Write(payload); errWrite != nil {
		t.Fatalf("zstd write: %v", errWrite)
	}
	if errClose := encoder.Close(); errClose != nil {
		t.Fatalf("zstd close: %v", errClose)
	}
	return compressed.Bytes()
}

func TestReadRequestBodyReturnsIdentityBody(t *testing.T) {
	gin.SetMode(gin.TestMode)
	payload := []byte(`{"model":"gpt-4o"}`)
	got, err := readRequestBodyFromTestRequest(t, payload, "")
	if err != nil {
		t.Fatalf("ReadRequestBody: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("ReadRequestBody() = %q, want %q", got, payload)
	}
}

func TestReadRequestBodyDecodesZstdBody(t *testing.T) {
	gin.SetMode(gin.TestMode)
	payload := []byte(`{"model":"gpt-4o"}`)
	got, err := readRequestBodyFromTestRequest(t, zstdEncodeTestBody(t, payload), "zstd")
	if err != nil {
		t.Fatalf("ReadRequestBody: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("ReadRequestBody() = %q, want decoded %q", got, payload)
	}
}

func TestReadRequestBodyRejectsUnsupportedEncodingEvenWhenBodyIsJSON(t *testing.T) {
	gin.SetMode(gin.TestMode)
	_, err := readRequestBodyFromTestRequest(t, []byte(`{"model":"gpt-4o"}`), "gzip")
	if err == nil || !strings.Contains(err.Error(), "unsupported request content encoding") {
		t.Fatalf("ReadRequestBody error = %v, want unsupported encoding", err)
	}
}

func TestReadRequestBodyAllowsExactRawLimit(t *testing.T) {
	gin.SetMode(gin.TestMode)
	payload := bytes.Repeat([]byte("x"), int(MaxRequestBodyBytes))
	got, err := readRequestBodyFromTestRequest(t, payload, "")
	if err != nil {
		t.Fatalf("ReadRequestBody: %v", err)
	}
	if len(got) != int(MaxRequestBodyBytes) {
		t.Fatalf("ReadRequestBody len = %d, want %d", len(got), MaxRequestBodyBytes)
	}
}

func TestReadRequestBodyAllowsExactDecodedLimit(t *testing.T) {
	gin.SetMode(gin.TestMode)
	payload := bytes.Repeat([]byte("x"), int(MaxRequestBodyBytes))
	got, err := readRequestBodyFromTestRequest(t, zstdEncodeTestBody(t, payload), "zstd")
	if err != nil {
		t.Fatalf("ReadRequestBody: %v", err)
	}
	if len(got) != int(MaxRequestBodyBytes) {
		t.Fatalf("ReadRequestBody len = %d, want %d", len(got), MaxRequestBodyBytes)
	}
}

func TestReadRequestBodyRejectsLargeZstdExpansion(t *testing.T) {
	gin.SetMode(gin.TestMode)

	payload := bytes.Repeat([]byte("x"), int(MaxRequestBodyBytes)+1)
	var compressed bytes.Buffer
	encoder, err := zstd.NewWriter(&compressed)
	if err != nil {
		t.Fatalf("zstd.NewWriter: %v", err)
	}
	if _, errWrite := encoder.Write(payload); errWrite != nil {
		t.Fatalf("zstd write: %v", errWrite)
	}
	if errClose := encoder.Close(); errClose != nil {
		t.Fatalf("zstd close: %v", errClose)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(compressed.Bytes()))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "zstd")
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = req

	_, err = ReadRequestBody(c)
	if err == nil || !(strings.Contains(err.Error(), "failed to decode zstd request body") || strings.Contains(err.Error(), "decoded request body exceeds")) {
		t.Fatalf("ReadRequestBody error = %v, want decoded body limit", err)
	}
}

// TestReadRequestBodyRejectsLargeWindowZstdFrame guards the decoder caps: a
// zstd frame may legally declare a window far larger than its content (the
// library default allows 512 MiB), which would make the decoder allocate that
// window up front. ReadRequestBody must reject it before any allocation.
func TestReadRequestBodyRejectsLargeWindowZstdFrame(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// Valid frame: magic, FHD (no FCS/single-segment/checksum/dict), window
	// descriptor with windowLog 29 (512 MiB, exponent 19, mantissa 0), then
	// one final raw block holding a single byte "A".
	frame := []byte{0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x98, 0x09, 0x00, 0x00, 0x41}

	// Sanity: a default decoder accepts the frame and yields "A", proving the
	// rejection below comes from the window cap, not from a malformed frame.
	unbounded, err := zstd.NewReader(bytes.NewReader(frame))
	if err != nil {
		t.Fatalf("zstd.NewReader(frame): %v", err)
	}
	decoded, errRead := io.ReadAll(unbounded)
	unbounded.Close()
	if errRead != nil {
		t.Fatalf("unbounded decode of crafted frame: %v", errRead)
	}
	if string(decoded) != "A" {
		t.Fatalf("unbounded decode = %q, want %q", decoded, "A")
	}

	_, err = readRequestBodyFromTestRequest(t, frame, "zstd")
	if err == nil || !strings.Contains(err.Error(), "zstd") {
		t.Fatalf("ReadRequestBody error = %v, want large-window zstd frame rejected", err)
	}
}

func TestReadRequestBodyRejectsOversizedRawBody(t *testing.T) {
	gin.SetMode(gin.TestMode)

	raw := bytes.Repeat([]byte("x"), int(MaxRequestBodyBytes)+1)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = req

	_, err := ReadRequestBody(c)
	if err == nil || !strings.Contains(err.Error(), "request body exceeds") {
		t.Fatalf("ReadRequestBody error = %v, want raw body limit", err)
	}
}
