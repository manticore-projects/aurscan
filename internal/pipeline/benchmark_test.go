package pipeline

import (
	"testing"

	"github.com/manticore-projects/aurscan/internal/scan"
)

// Keep this runnable against the pre-advisory pipeline for comparisons.
func BenchmarkDefaultPipeline(b *testing.B) {
	b.Setenv("AURSCAN_RULES_ONLY", "1")
	b.Setenv("AURSCAN_FETCH_REMOTE", "")
	files := scan.Files{"PKGBUILD": "pkgname=demo\nbuild(){ npm ci; }"}
	b.ReportAllocs()
	for b.Loop() {
		Run("demo", files, "")
	}
}
