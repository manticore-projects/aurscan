package decision

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/manticore-projects/aurscan/internal/rules"
)

func TestPatchEvidence(t *testing.T) {
	b, err := os.ReadFile("../../testdata/firefox-patch-bin/PKGBUILD")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"PKGBUILD": string(b)}
	got, err := Candidates(files, rules.Scan(files))
	if err != nil || len(got) != 1 || got[0].ID != "source_relationship" {
		t.Fatalf("Firefox patch evidence = %+v, %v", got, err)
	}
	seen := map[int]bool{}
	for _, e := range got[0].Evidence {
		seen[e.Line] = true
		if e.File != "PKGBUILD" || !strings.Contains(strings.Split(string(b), "\n")[e.Line-1], e.Snippet) {
			t.Fatalf("wrong source attribution: %+v", e)
		}
	}
	if !seen[17] || !seen[21] || !seen[23] {
		t.Fatalf("missing origin, directory change or execution line: %+v", got)
	}
	body, err := json.Marshal(got[0].State)
	if err != nil || !strings.Contains(string(body), "apply-patch.sh") || !strings.Contains(string(body), "zenbrowser-patch.git") || strings.Contains(string(body), "SANITIZED") {
		t.Fatalf("unexpected state %s, %v", body, err)
	}
}

func TestPatchInput(t *testing.T) {
	files := map[string]string{"PKGBUILD": `pkgname=demo
source_x86_64=('fix.patch::https://example.org/maintainer/patches/12')
prepare() { patch -Np1 < "$srcdir/fix.patch"; }`}
	got, err := Candidates(files, rules.Scan(files))
	if err != nil || len(got) != 1 || len(got[0].Evidence) != 2 || got[0].Evidence[1].Snippet != `patch -Np1 < "$srcdir/fix.patch"` {
		t.Fatalf("missing patch input: %+v, %v", got, err)
	}
}

func TestDependencyGroup(t *testing.T) {
	files := map[string]string{
		"PKGBUILD":          "pkgname=tool\nbuild() { npm ci; npm ci; npx util; }",
		"package-lock.json": "private contents",
	}
	got, err := Candidates(files, rules.Scan(files))
	if err != nil || len(got) != 1 || len(got[0].Evidence) != 2 || got[0].Evidence[1].Snippet != "npx util" {
		t.Fatalf("dependency grouping: %+v, %v", got, err)
	}
	body, err := json.Marshal(got[0].State)
	if err != nil || !strings.Contains(string(body), "package-lock.json") || strings.Contains(string(body), "private contents") {
		t.Fatalf("unexpected lockfile state %s, %v", body, err)
	}
}

func TestDependencyEvidence(t *testing.T) {
	for _, command := range []string{
		"npm ci", "npm install", "bun install widget", "pnpm install --frozen-lockfile", "yarn install",
		"cargo build --locked", "pip install --require-hashes -r requirements.txt", "go build ./cmd/tool", "go mod download",
		"python -m pip install .", "python3 -m pip install --no-deps .", "npm --prefix app ci", "npm 'install'", `npm "ci"`,
	} {
		t.Run(command, func(t *testing.T) {
			files := map[string]string{"PKGBUILD": "pkgname=example\npkgdesc='A desktop editor'\nbuild() { " + command + "; }"}
			got, err := Candidates(files, rules.Scan(files))
			if err != nil || len(got) != 1 || got[0].ID != "dependency_relationship" || len(got[0].Evidence) != 1 || got[0].Evidence[0].Snippet != command || got[0].Evidence[0].Line != 3 {
				t.Fatalf("command evidence: %+v, %v", got, err)
			}
			state, err := json.Marshal(got[0].State)
			if err != nil || !strings.Contains(string(state), "build") || !strings.Contains(string(state), "desktop editor") {
				t.Fatalf("missing package or stage context in %s: %v", state, err)
			}
		})
	}
}

func TestEvidenceOrderAndScope(t *testing.T) {
	files := map[string]string{
		"PKGBUILD":               "pkgname=tool\ninstall=例.install\nsource=('fix::git+https://example.org/fix.git')\nprepare(){ bash fix/patch.sh; }",
		"例.install":              "post_install(){ bun install extra; }",
		"README":                 "npm install extra",
		"remote-fetch/vendor.sh": "npm install extra",
		"artifact.sh":            rules.ArtifactContent,
		"data.sh":                rules.ClassifyBinary([]byte{0}, 0644),
	}
	hits := rules.Scan(files)
	got, err := Candidates(files, hits)
	if err != nil || len(got) != 2 || got[0].ID != "source_relationship" || got[1].ID != "dependency_relationship" || len(got[1].Evidence) != 1 || got[1].Evidence[0].File != "例.install" {
		t.Fatalf("unexpected candidates: %+v, %v", got, err)
	}
	for range 10 {
		next, err := Candidates(files, hits)
		if err != nil || !reflect.DeepEqual(got, next) {
			t.Fatalf("unstable candidate selection: %+v, %v", next, err)
		}
	}
}

func TestNoCandidates(t *testing.T) {
	files := map[string]string{"PKGBUILD": "pkgname=tool\n# npm install extra\npackage(){ echo 'npm ci'; printf 'bash fix.sh'; python demo.py install; npm --prefix install help; }"}
	if got, err := Candidates(files, rules.Scan(files)); err != nil || len(got) > 0 {
		t.Fatalf("comment or quoted prose selected: %+v, %v", got, err)
	}
}

func TestInsufficientEvidence(t *testing.T) {
	if got, err := Candidates(map[string]string{"PKGBUILD": "depends=(nodejs)\nbuild(){ npm ci; }"}, nil); !errors.Is(err, ErrIncomplete) || got != nil {
		t.Fatalf("missing package context: %+v, %v", got, err)
	}
	for name, src := range map[string]string{
		"missing file":  "install=missing.install\nbuild(){ npm ci; }",
		"invalid shell": "build(){ npm install",
		"oversize":      "pkgdesc='" + strings.Repeat("x", 16<<10) + "'\nbuild(){ npm ci; }",
		"too many":      "build(){ " + strings.Repeat("npm install extra;\n", 9) + "}",
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"PKGBUILD": "pkgname=tool\n" + src}
			got, err := Candidates(files, rules.Scan(files))
			if !errors.Is(err, ErrIncomplete) || len(got) != 0 {
				t.Fatalf("got %+v, %v, want incomplete analysis", got, err)
			}
		})
	}
}

func BenchmarkCandidates(b *testing.B) {
	files := map[string]string{"PKGBUILD": "pkgname=tool\nsource=('fix::git+https://example.org/fix.git')\nprepare(){ bash fix/patch.sh; }\nbuild(){ npm ci; }"}
	hits := rules.Scan(files)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Candidates(files, hits); err != nil {
			b.Fatal(err)
		}
	}
}

func TestEvidenceRelationships(t *testing.T) {
	files := map[string]string{"PKGBUILD": "pkgname=demo\ninstall=postinst\nbuild(){ cd other && npm ci; }", "postinst": "post_install(){ bun install extra; }", "unreferenced.sh": "npm ci", "old.install": "npm install"}
	got, err := Candidates(files, rules.Scan(files))
	if err != nil || len(got) != 1 || len(got[0].Evidence) != 3 || got[0].Evidence[0].Snippet != "cd other" || got[0].Evidence[2].File != "postinst" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestUnresolvedSourceOrigin(t *testing.T) {
	files := map[string]string{"PKGBUILD": "pkgname=tool\nurl=https://tool.example.org\n_patch=https://other.example.net/fix.patch\nsource=(\"https://tool.example.org/release.tar.gz\" \"$_patch\")\nprepare(){ patch < fix.patch; }"}
	got, err := Candidates(files, rules.Scan(files))
	if !errors.Is(err, ErrIncomplete) {
		t.Fatalf("ambiguous origin passed through: %+v %v", got, err)
	}
}
