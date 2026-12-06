package yay

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/manticore-projects/aurscan/internal/aur"
	"github.com/manticore-projects/aurscan/internal/pipeline"
	"github.com/manticore-projects/aurscan/internal/scan"
	"github.com/manticore-projects/aurscan/internal/skip"
	"github.com/manticore-projects/aurscan/internal/ui"
)

// envSelectScan opts into scanning AUR upgrades at yay's UpgradeSelect step,
// before anything is downloaded, so a flagged package can be skipped in the
// same run (#94). Off by default because it scans each upgrade twice: once
// here from the AUR snapshot, and again at build time with the downloaded
// sources, which is a different input and so a second model call.
const envSelectScan = "AURSCAN_SELECT_SCAN"

// upgrade is one AUR upgrade as yay's UpgradeSelect event describes it.
type upgrade struct{ Name, Base, Version string }

// UpgradeSelect is `aurscan --upgrade-select <outfile> [<name> <base> <version>]...`,
// called from aurscan's yay v13 UpgradeSelect hook. It writes the package
// names to exclude from this upgrade to outfile, one per line, and exits 0;
// exit 1 means the user chose to quit and the hook aborts the run.
//
// This step is a convenience in front of the build-time gate, not a
// replacement for it: everything not excluded here is still scanned after
// download. So an operational problem here — bad arguments, an unreadable
// ledger, a failed fetch — excludes nothing and lets the run continue to that
// gate, rather than aborting the user's whole upgrade.
func UpgradeSelect(args []string) int {
	if len(args) < 1 || (len(args)-1)%3 != 0 {
		fmt.Fprintln(os.Stderr, ui.Yellow("aurscan: --upgrade-select: malformed arguments; nothing excluded"))
		return 0
	}
	outfile := args[0]
	var ups []upgrade
	for i := 1; i+2 < len(args); i += 3 {
		ups = append(ups, upgrade{Name: args[i], Base: args[i+1], Version: args[i+2]})
	}
	exclude, quit := selectExclusions(ups, os.Getenv(envSelectScan) == "1")
	if err := os.WriteFile(outfile, []byte(strings.Join(exclude, "\n")+"\n"), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, ui.Yellow("aurscan: could not write exclusions: "+err.Error()))
	}
	if quit {
		return 1
	}
	return 0
}

// selectExclusions applies the skip ledger and, if scanAll, the up-front scan.
// It returns the package names to exclude and whether the user chose to quit.
func selectExclusions(ups []upgrade, scanAll bool) (exclude []string, quit bool) {
	byBase := map[string][]upgrade{}
	var bases []string
	for _, u := range ups {
		if _, seen := byBase[u.Base]; !seen {
			bases = append(bases, u.Base)
		}
		byBase[u.Base] = append(byBase[u.Base], u)
	}
	sort.Strings(bases)

	excludeBase := func(base string) {
		for _, u := range byBase[base] {
			exclude = append(exclude, u.Name)
		}
	}

	ledger := skip.Load()
	var stale, remaining []string
	for _, base := range bases {
		version := byBase[base][0].Version
		e, ok := ledger[base]
		switch {
		case ok && e.Matches(version):
			excludeBase(base)
			note := "until a new version is published"
			if version == skip.DevelVersion {
				note = "VCS package: until `aurscan --unskip " + base + "`"
			}
			fmt.Printf("%s %s %s (skipped earlier; %s)\n", ui.Yellow("aurscan: leaving out"), base, e.Version, note)
		case ok:
			// A new version replaces the one that was skipped: scan it normally.
			stale = append(stale, base)
			remaining = append(remaining, base)
		default:
			remaining = append(remaining, base)
		}
	}
	if len(stale) > 0 {
		skip.Remove(stale...)
		fmt.Printf("%s %s\n", ui.Dim("aurscan: new version published, skip cleared for:"), strings.Join(stale, " "))
	}
	if !scanAll || len(remaining) == 0 {
		return exclude, false
	}

	tty, ttyErr := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if ttyErr == nil {
		defer tty.Close()
	}
	for _, base := range remaining {
		r, ok := scanSnapshot(base)
		if !ok || (r.V.Verdict == "OK" && !r.Fallback) {
			continue // clean, or not scannable here: the build-time gate decides
		}
		if ttyErr != nil {
			// No one to ask. Leave it out of this run only; record nothing,
			// because the user made no decision.
			excludeBase(base)
			fmt.Printf("%s %s flagged %s; left out of this run (no terminal to ask)\n",
				ui.Yellow("aurscan:"), base, r.V.Verdict)
			continue
		}
		switch ui.SelectChoice(r, tty, tty) {
		case ui.Skip:
			excludeBase(base)
			if err := skip.Add(base, byBase[base][0].Version); err != nil {
				fmt.Fprintln(tty, "  (skip applies to this run only: "+err.Error()+")")
			}
		case ui.Abort:
			return exclude, true
		}
	}
	return exclude, false
}

// scanSnapshot scans an AUR package base from its snapshot. ok is false when
// the snapshot cannot be fetched; that is not a verdict, and the package goes
// on to the build-time gate.
func scanSnapshot(base string) (scan.Result, bool) {
	var rep string
	if info, err := aur.Lookup(base); err == nil && info != nil {
		rep = info.Reputation()
	}
	files, found, err := aur.FetchSnapshot(base)
	if err != nil || !found {
		return scan.Result{}, false
	}
	ui.Progress(base, len(files))
	return pipeline.Run(base, files, rep), true
}
