package decision

import (
	"encoding/json"
	"testing"
)

func BenchmarkDecodeResponse(b *testing.B) {
	req := clientRequest()
	raw := []byte(clientReply)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := decodeResponse(raw, req); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncodeRequest(b *testing.B) {
	req := clientRequest()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := json.Marshal(req); err != nil {
			b.Fatal(err)
		}
	}
}
