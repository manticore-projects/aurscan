package decision

import "testing"

// The input to the syntax walker is untrusted and its offsets are used for
// slicing the original source, including multiline shell commands.
func FuzzCandidates(f *testing.F) {
	for _, seed := range []string{"pkgname=x\nsource=('fix.patch')", "pkgname=x\nprepare(){ patch < a.diff; }", "pkgname=x\nbuild(){ npm ci; }", "pkgname=x\ncat <<END\nhello\nEND\n", "pkgname=x\ncat <(sh script.sh)", "pkgname=x\n \x00 \xff"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, src string) {
		if len(src) > 64<<10 {
			t.Skip()
		}
		candidates, err := Candidates(map[string]string{"PKGBUILD": src}, nil)
		if err != nil {
			return
		}
		for _, c := range candidates {
			if len(c.Evidence) == 0 || len(c.Evidence) > maxObservations {
				t.Fatalf("bad evidence count %d", len(c.Evidence))
			}
			for _, e := range c.Evidence {
				if e.Line < 1 || e.File != "PKGBUILD" || len(e.Snippet) > len(src) {
					t.Fatalf("invalid source location %+v", e)
				}
			}
		}
	})
}
