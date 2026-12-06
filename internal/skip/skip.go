// Package skip records packages the user chose to leave out of upgrades (#94).
//
// Neither yay nor paru lets a per-package hook drop one package from a running
// transaction: both run the hook for every package before building anything,
// and any failure aborts the whole run. What yay v13 does offer is the
// UpgradeSelect event, whose hook can exclude upgrades before anything is
// downloaded. So a skip is a decision recorded here and applied there:
// choosing [s]kip at the build-time prompt ends the current run, and the next
// `yay -Syu` leaves the package out.
//
// An entry is pinned to the version that was flagged. When a new version is
// published the entry no longer matches, is dropped, and the new version is
// scanned like any other: a skip is "not this version", never "never again".
// VCS packages are the exception — yay reports their remote version as
// "latest-commit", so there is no version to pin to and the entry holds until
// `aurscan --unskip`.
package skip

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Entry is one skipped package base.
type Entry struct {
	Base    string
	Version string // full version as the AUR reports it: [epoch:]pkgver-pkgrel
	Time    time.Time
}

// Path is the ledger file: $XDG_STATE_HOME/aurscan/skipped, else
// ~/.local/state/aurscan/skipped. State, not cache: it records a decision the
// user made, and clearing a cache directory should not silently undo it.
func Path() string {
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return ""
		}
		base = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(base, "aurscan", "skipped")
}

// Load reads the ledger. A missing file is an empty ledger. Malformed lines
// are ignored: the worst a corrupt ledger can do is fail to skip something,
// which leaves the build-time gate in charge — the safe direction.
func Load() map[string]Entry {
	out := map[string]Entry{}
	p := Path()
	if p == "" {
		return out
	}
	f, err := os.Open(p)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		e := Entry{Base: fields[0], Version: fields[1]}
		if len(fields) >= 3 {
			e.Time, _ = time.Parse(time.RFC3339, fields[2])
		}
		out[e.Base] = e
	}
	return out
}

// save writes the ledger atomically (temp file + rename) so a crash mid-write
// cannot leave a truncated file behind.
func save(m map[string]Entry) error {
	p := Path()
	if p == "" {
		return fmt.Errorf("cannot determine state directory for the skip ledger")
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	bases := make([]string, 0, len(m))
	for b := range m {
		bases = append(bases, b)
	}
	sort.Strings(bases)
	var sb strings.Builder
	sb.WriteString("# aurscan skip ledger: <pkgbase> <version> <time>. Managed by aurscan; see `aurscan --unskip`.\n")
	for _, b := range bases {
		e := m[b]
		fmt.Fprintf(&sb, "%s %s %s\n", e.Base, e.Version, e.Time.UTC().Format(time.RFC3339))
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(sb.String()), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// Add records base at version, replacing any earlier entry for base.
func Add(base, version string) error {
	if base == "" || version == "" || strings.ContainsAny(base+version, " \t\n") {
		return fmt.Errorf("refusing to record skip for %q %q", base, version)
	}
	m := Load()
	m[base] = Entry{Base: base, Version: version, Time: time.Now()}
	return save(m)
}

// Remove drops the named bases. It returns the ones that were present.
func Remove(bases ...string) ([]string, error) {
	m := Load()
	var removed []string
	for _, b := range bases {
		if _, ok := m[b]; ok {
			delete(m, b)
			removed = append(removed, b)
		}
	}
	if len(removed) == 0 {
		return nil, nil
	}
	return removed, save(m)
}

// DevelVersion is the remote version yay reports for VCS packages, which have
// no fixed version until built.
const DevelVersion = "latest-commit"

// Matches reports whether e covers an upgrade to remoteVersion: the same
// version, or any version of a VCS package.
func (e Entry) Matches(remoteVersion string) bool {
	return remoteVersion == e.Version || remoteVersion == DevelVersion
}

// SrcinfoVersion reads pkgbase and the full version from a build directory's
// .SRCINFO, in the form the AUR reports it: [epoch:]pkgver-pkgrel. That is the
// string yay's UpgradeSelect event carries as remote_version, so an entry
// recorded from the build directory matches the next run's upgrade.
func SrcinfoVersion(dir string) (base, version string, err error) {
	data, err := os.ReadFile(filepath.Join(dir, ".SRCINFO"))
	if err != nil {
		return "", "", err
	}
	var pkgver, pkgrel, epoch string
	for _, line := range strings.Split(string(data), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "pkgbase":
			if base == "" {
				base = v
			}
		case "pkgver":
			if pkgver == "" {
				pkgver = v
			}
		case "pkgrel":
			if pkgrel == "" {
				pkgrel = v
			}
		case "epoch":
			if epoch == "" {
				epoch = v
			}
		}
	}
	if base == "" || pkgver == "" || pkgrel == "" {
		return "", "", fmt.Errorf(".SRCINFO in %s lacks pkgbase/pkgver/pkgrel", dir)
	}
	version = pkgver + "-" + pkgrel
	if epoch != "" && epoch != "0" {
		version = epoch + ":" + version
	}
	return base, version, nil
}
