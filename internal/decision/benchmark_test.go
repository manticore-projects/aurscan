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
		if _, err := decodeNative(raw, req); err != nil {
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

func BenchmarkGenerative(b *testing.B) {
	req := generationRequest()
	for _, protocol := range []string{"openai-chat", "openai-responses", "ollama", "anthropic", "gemini"} {
		b.Run(protocol, func(b *testing.B) {
			cfg := Config{Protocol: protocol, Format: "schema"}
			data := []byte(fillGeneration(generationFixtures[protocol], labels))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := encodeGenerative(cfg, req); err != nil {
					b.Fatal(err)
				}
				if _, err := decodeGenerative(cfg, req, data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
