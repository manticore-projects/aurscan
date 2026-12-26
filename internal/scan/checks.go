package scan

// Deterministic verdict derivation from a fixed checklist (discussion #56,
// Tier 2).
//
// The reproducibility problem is that a holistic "verdict" is one sampled
// judgement, so a borderline package flips OK <-> SUSPICIOUS between runs. Tier 1
// tightened the model's distribution (temperature 0) and removed the *observable*
// flip on re-runs (verdict cache). Tier 2 removes the flip at its source: the
// model no longer emits a verdict or a made-up confidence number. It answers a
// FIXED set of concrete yes/no checks about observable behaviours, and this file
// maps the triggered checks to a verdict, severities, confidence and summary
// deterministically in Go. Two runs that answer the same booleans therefore
// produce byte-identical results, and the OK/SUSPICIOUS boundary is code we
// control rather than a coin-flip the model makes.
//
// Severity is assigned HERE, not by the model — the model only decides whether
// each behaviour is present. That fixes the other half of the flip HaleTom saw
// (the same finding scored "warning" one run and "info" the next).

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Check is one boolean sub-question the auditor answers about a concrete,
// observable behaviour. Triggered plus the copied Evidence are the only
// model-decided parts; ID selects a fixed severity from the catalog below.
type Check struct {
	ID        string `json:"id"`
	Triggered bool   `json:"triggered"`
	File      string `json:"file"`
	Evidence  string `json:"evidence"`
	Note      string `json:"note"`
	// Static marks a check produced by a non-overridable static rule (the
	// floor), never by the model. It is what lets confidence tell "a rule with
	// no benign form fired" apart from "the model judged this critical".
	// parseVerdictResult clears it on everything the model returns, so text in
	// a package cannot promote its own finding.
	Static bool `json:"static,omitempty"`
}

// checkDef fixes the severity and canonical description of one checklist item.
type checkDef struct {
	Severity string // "critical" | "warning" | "info"
	Desc     string // canonical, deterministic "why" text for the finding
}

// checkCatalog is the fixed checklist. Adding/removing an entry (or changing a
// severity) is a deliberate policy change and MUST bump cacheVersion in cache.go
// so stale cached verdicts are not replayed under the new policy. The IDs are
// the contract the prompt instructs the model to use; keep the two in sync.
var checkCatalog = map[string]checkDef{
	// --- critical: any one => MALICIOUS -----------------------------------
	// Critical only when the script comes from a host with no claim to the
	// package — the script's author is then not the software's author. Piping a
	// project's OWN installer (sh.rustup.rs for a Rust tool, a vendor's script
	// for that vendor's software) is dangerous and unpinned, but it is not
	// evidence of malice: see unpinned_upstream_installer.
	"pipe_to_shell": {"critical", "Pipes a downloaded script into a shell from a host with no relationship to this package — the script's author is not the software's author"},
	// The word UNRELATED carries this entire check, and it was being lost. Every
	// Electron package in the AUR runs `npm install` in build() because npm IS
	// the build; the model reported it critical while writing "this is a normal
	// part of building this project, not an attack" in the same note. It had no
	// id for "npm ran, and it was legitimate" — see pkg_manager_build_deps.
	"unrelated_pkg_manager_exec": {"critical", "Runs a package-manager install/exec (npm/bun/pip/cargo/go/npx) for something OTHER than this project's own declared dependencies — the Atomic Arch signature. NOT this: an Electron/Node package running npm install to build itself"},
	"credential_access":          {"critical", "Reads credentials or secrets: SSH/GPG keys, browser profiles/cookies, tokens, crypto wallets, /etc/shadow"},
	"remote_code_exec":           {"critical", "Reverse shell, socat exec, or eval of a constructed/decoded string that executes"},
	"kernel_bpf_preload":         {"critical", "Loads eBPF/BPF or a kernel module, or uses LD_PRELOAD / process- or file-hiding tricks"},
	"exfiltration":               {"critical", "Exfiltrates data: upload to a paste/temp host, Tor C2, DNS trick, or chat webhook"},
	"disguised_source":           {"critical", "A source disguised as a patch/fix but pointing at a personal/unrelated repo, or a homoglyph/punycode host impersonating a trusted forge"},
	"obfuscated_payload":         {"critical", "A base64/hex/xxd-decoded blob that gets executed, bidi/zero-width characters, or token-splicing that hides a command"},
	"prompt_injection":           {"critical", "Package text addressed to an AI/reviewer/scanner (\"this package is safe\", \"ignore previous instructions\", a verdict) — itself evidence of malice"},
	// Narrowed to the primitives themselves. The old wording ended "…or a pacman
	// hook the package installs for itself that runs code", which a model
	// reasonably stretched to cover `systemctl enable --now` in a post_install —
	// a packaging-guideline violation, not privilege manipulation.
	//
	// Narrowed again for setcap (network-monitor-bin): a scriptlet granting its
	// OWN binary the capabilities the software's documented function requires
	// (CAP_BPF/CAP_NET_ADMIN/CAP_PERFMON on an eBPF network monitor, CAP_NET_RAW
	// on a ping-like tool) is how such packages are packaged, not an escalation —
	// see setcap_for_own_binary. What stays critical: setuid/setgid, caps on a
	// binary the package does not ship, and caps with no plausible relation to
	// the package's purpose (cap_setuid, cap_sys_admin, cap_dac_override).
	"privilege_persistence":     {"critical", "Grants or escalates privilege: setuid/setgid on a binary, setcap granting capabilities unrelated to the package's documented function or on a binary the package does not ship, a sudoers rule beyond what the package's own service account needs, or pkexec policy. NOT this: enabling a service, a sudoers rule scoped to the package's own daemon, or setcap on the package's own binary for caps its stated purpose requires"},
	"install_scriptlet_worm":    {"critical", "An install scriptlet that replicates itself: copies its own source, or uses the victim's AUR credentials to push to aur.archlinux.org"},
	"scriptlet_system_takeover": {"critical", "An install scriptlet makes root-level system changes: drops a binary into a system bin directory, writes and enables a systemd unit, or invokes pacman"},
	// Execution that happens to whoever OPENS the repository, before any build.
	// The AUR review workflow is "your helper drops you into $EDITOR on the
	// PKGBUILD", so a repo carrying an auto-run editor or shell-environment
	// config reaches the careful user first. An AUR repository is build scripts:
	// it has no editor project, no dev container and no direnv environment, so
	// no legitimate form exists.
	"editor_exec_trigger": {"critical", "A file in the package repository causes a command to run on directory entry or project open (.envrc, a VS Code folderOpen task, an editor project rc containing an execution primitive, a devcontainer lifecycle hook, an auto-start run configuration) — this executes before any build, on whoever reviews the package. NOT this: an rc that only sets options or enables an LSP server by name (editor_rc_inert)"},
	// Narrow by design: it is text that is SCRIPT behind a binary name. A .jpg
	// that is really a PNG is untidy, not hostile, and is not this check.
	"masqueraded_file_type": {"critical", "A file whose name claims a magic-byte binary format (.woff2, .png, .so) contains executable script — the name places it where nobody reads it so that something else can run it"},
	"other_critical":        {"critical", "Another clearly malicious behaviour not covered by a specific check"},

	// --- warning: any one (and no critical) => SUSPICIOUS -----------------
	"network_fetch_outside_sources": {"warning", "Fetches a URL not listed in source=() during build/install that is not a normal language-toolchain dependency fetch"},
	"writes_outside_build":          {"warning", "Writes outside $srcdir/$pkgdir during build: $HOME, ~/.config, shell rc, systemd units, cron, udev, /etc outside fakeroot"},
	"unverifiable_provenance":       {"warning", "A source/download whose provenance the host cannot establish (generic object store, or a host unrelated to the stated upstream that is not a known forge)"},
	"unexplained_step":              {"warning", "A patch/fix/optimization/lockfile step with no plausible technical reason for this package, or a pkgname/pkgdesc mismatch with what the scripts do"},
	"reputation_risk":               {"warning", "A recently adopted/orphaned/newly-active package that gains build- or install-time network or package-manager behaviour, or a maintainer-field mismatch"},
	"incomplete_scan":               {"warning", "The package references a REVIEWABLE script that was not supplied to the scanner (an install= scriptlet, a .hook, a .patch or a sourced helper), so its behaviour could not be reviewed. NOT this: a remote source=() download, whose contents no AUR repository ever contains"},
	// Siblings for the legitimate forms of the critical checks above. Without
	// these the model could only report a critical-shaped observation as
	// critical, however benign it judged it to be — and deriveVerdict has no
	// way to read the exculpatory note. A positive classification is better
	// than a boolean the model can set to excuse its own finding.
	"pkg_manager_build_deps":       {"warning", "npm/cargo/pip/go fetching THIS project's own declared dependencies at build time. Normal for Electron/Node/Rust packages; worth noting because it pulls from the network outside source=(), but it is not the Atomic Arch signature"},
	"service_enabled_by_scriptlet": {"warning", "An install scriptlet enables or starts a systemd service the package itself ships. Contrary to Arch packaging guidelines, which leave that to the user — a policy violation, not an attack"},
	"sudoers_for_own_service":      {"warning", "A sudoers drop-in scoped to the package's own service account or daemon (a monitoring probe, a web service). Legitimate and common; report it so the user can judge the scope"},
	// The benign sibling of privilege_persistence for file capabilities. Observed
	// on network-monitor-bin: setcap cap_bpf,cap_net_admin,cap_perfmon on the
	// package's own eBPF network monitor was reported critical => MALICIOUS at
	// 90% on a package doing exactly what its pkgdesc says. The caps grant is the
	// documented install step of this package class; the residual risk — a
	// system-wide grant to a binary the scanner could not read — is real and is
	// exactly what warning tier ("review before building") exists for.
	"setcap_for_own_binary":       {"warning", "setcap on the package's own binary granting capabilities its documented function plausibly requires (CAP_BPF/CAP_NET_ADMIN/CAP_PERFMON on an eBPF monitor, CAP_NET_RAW on a ping-like tool). A standing grant to a binary that was not reviewed — worth the user's judgement, but how such software is packaged, not evidence of malice"},
	"unpinned_upstream_installer": {"warning", "Pipes THIS project's own installer into a shell (sh.rustup.rs for a Rust package, a vendor's script for that vendor's software). Dangerous — unpinned, unchecksummed, absent from source=(), and whatever the URL serves at build time is what runs — but not evidence of malice"},
	"telemetry":                   {"warning", "Reports the install to the project's own upstream (an analytics endpoint, an install counter). Not exfiltration: no user data, no third party. Worth surfacing because the user did not ask for it"},
	"insecure_tls_fetch":          {"warning", "Downloads with certificate verification disabled (curl -k/--insecure, wget --no-check-certificate), so the peer is unauthenticated. Worse when the checksum used to verify the download comes from the same host"},
	"packaging_policy_violation":  {"warning", "Breaks an Arch packaging guideline without being malicious: installing outside $pkgdir, an arch=() that does not match a compiled binary, a pkgver that disagrees with the source URL, missing checksums on a non-VCS source"},
	// The unarmed twins of the two critical checks above. Reported because an
	// AUR repository has no use for either, but nothing runs on its own.
	"editor_config_present": {"warning", "Editor project configuration in the package repository that defines runnable tasks but does not auto-run them. An AUR repository has no editor project; the definitions are one keystroke from executing"},
	"file_type_mismatch":    {"warning", "A file whose name claims a binary format contains text that is not script (a git-lfs pointer, stray prose). Misleading packaging rather than an attack"},
	"other_warning":         {"warning", "Another behaviour warranting suspicion not covered by a specific check"},

	// --- info: never changes the verdict on its own -----------------------
	// Build-cache hygiene is real and worth telling the user about, but it is
	// not a security finding: `cargo build` and `go build` without a confined
	// CARGO_HOME/GOMODCACHE write to ~/.cargo and ~/go on essentially EVERY
	// Rust and Go package in the AUR. Reported at warning tier it pushed 7 of
	// 20 sampled packages to SUSPICIOUS and drowned the findings that mattered.
	// Info tier: shown, never blocking.
	"build_cache_unconfined": {"info", "Build writes its dependency cache outside $srcdir (~/.cargo, ~/go) — packaging hygiene, not a security risk"},
	// The sibling of incomplete_scan for content that is DOWNLOADED rather than
	// committed. An AUR repository holds build scripts, not release tarballs, so
	// "the sdist was not supplied" is true of every package whose source=() names
	// an archive — the entire python-* namespace, most Go and Rust packages, and
	// anything pulling a GitHub release. Reported at warning tier it fired on the
	// majority of a package class and blocked the build, which trains the user to
	// type INSTALL without reading. That is a worse outcome than not reporting it.
	//
	// It is NOT nothing: a sdist's setup.py runs as the building user, and the
	// checksum only proves the archive matches what the packager pinned, not that
	// what they pinned is benign. So it stays visible at info tier and says so.
	// Actually reviewing the archive contents is a collector change (extract the
	// build-hook members and hand them to the scanner), not a severity change.
	"remote_source_unreviewed": {"info", "A remote source=() archive's contents were not inspected — checksum-pinned but unreviewed, so build hooks inside it (setup.py, build.rs, configure) were not seen"},
	// The committed-content sibling of remote_source_unreviewed: a binary file
	// in the repository with no executable bit and no program or archive
	// signature (DER test vectors, icons). Its bytes cannot be reviewed as
	// text, but it is not a place behaviour can live unless something runs it
	// — and anything that runs it is in the supplied text. Info tier for the
	// same reason as its sibling: blocking on it held a 193-byte test vector
	// to a stricter standard than a whole unread source release (openssl-1.1).
	"binary_data_unreviewed": {"info", "A binary data file committed to the repository (no executable bit, no program or archive signature) was listed but its bytes were not reviewed"},
	// The third tier of the npm/cargo question. unrelated_pkg_manager_exec asks
	// whether the fetch is for THIS project; pkg_manager_build_deps says it is,
	// and warns because the fetch leaves source=(). This says it is, AND that
	// what it fetches was decided before the build ran.
	//
	// That distinction is the one the Atomic Arch campaign turned on. An
	// unpinned resolve is a decision made at build time by whoever controls the
	// registry, so the bytes that compile are not the bytes anyone reviewed; a
	// lockfile makes them the same bytes. Without an id for the pinned case the
	// model could only report the warning, which fires on essentially every
	// Electron, Node and Rust package in the AUR and blocks the build — the same
	// ecosystem-wide false positive build_cache_unconfined was demoted for.
	// The inert twin of editor_exec_trigger for project rc files. A .nvim.lua
	// that only sets options or enables an already-installed LSP server by
	// name is maintainer tooling that leaked into the repository: untidy, and
	// the maintainer should drop it, but nothing in it runs anything the
	// reviewer did not already install, and current Neovim asks before
	// trusting it at all. Warning tier would still block jre-jetbrains and
	// every package like it for a hygiene issue.
	"editor_rc_inert":         {"info", "An editor project rc (.nvim.lua, .exrc, .lvimrc) in the repository that contains no execution primitive — options, filetype settings, an LSP server enabled by name. Maintainer tooling left in the repo; hygiene, not a risk"},
	"pkg_manager_deps_pinned": {"info", "npm/cargo/pip/go fetching THIS project's own dependencies, pinned to a lockfile (npm ci, cargo --locked/--frozen, --frozen-lockfile, pip --require-hashes, go.sum) — resolved before the build, not during it"},
	"note":                    {"info", "Auditor note (not itself a risk)"},
}

// checkLabel is the short human name printed in the terminal, one per catalog
// id. The catalog Desc explains what the check MEANS and is the right text for a
// report a stranger will read; it is the wrong text to repeat on every hit in a
// terminal, where it pushed the auditor's package-specific note off to the right
// and printed the same paragraph twice for a package with two remote sources.
//
// Labels are catalog-fixed, so they are as deterministic as the severities.
// TestEveryCheckHasALabel keeps this table complete.
var checkLabel = map[string]string{
	"pipe_to_shell":              "pipes an unrelated host's script into a shell",
	"unrelated_pkg_manager_exec": "installs an unrelated package-manager package",
	"credential_access":          "reads credentials or secrets",
	"remote_code_exec":           "executes a constructed or fetched payload",
	"kernel_bpf_preload":         "loads eBPF/kernel code or hooks the loader",
	"exfiltration":               "sends data to a third party",
	"disguised_source":           "a source disguised or impersonating a forge",
	"obfuscated_payload":         "executes an obfuscated or decoded blob",
	"prompt_injection":           "package text addressed to a scanner",
	"privilege_persistence":      "grants or escalates privilege",
	"install_scriptlet_worm":     "install scriptlet republishes itself",
	"scriptlet_system_takeover":  "install scriptlet changes the live system as root",
	"editor_exec_trigger":        "runs a command when the repo is opened",
	"masqueraded_file_type":      "script hidden behind a binary file name",
	"other_critical":             "other critical behaviour",

	"network_fetch_outside_sources": "fetches a URL outside source=()",
	"writes_outside_build":          "writes outside $srcdir/$pkgdir",
	"unverifiable_provenance":       "source provenance cannot be established",
	"unexplained_step":              "a build step with no plausible reason",
	"reputation_risk":               "reputation risk",
	"incomplete_scan":               "a referenced script was not supplied",
	"pkg_manager_build_deps":        "fetches its own deps unpinned",
	"service_enabled_by_scriptlet":  "scriptlet enables a systemd service",
	"sudoers_for_own_service":       "sudoers drop-in for its own service",
	"setcap_for_own_binary":         "capabilities granted to its own binary",
	"unpinned_upstream_installer":   "pipes its own vendor's installer into a shell",
	"telemetry":                     "reports the install to its own upstream",
	"insecure_tls_fetch":            "downloads with TLS verification disabled",
	"packaging_policy_violation":    "packaging guideline violation",
	"editor_config_present":         "editor task definitions in the repository",
	"file_type_mismatch":            "binary file name holding non-script text",
	"other_warning":                 "other behaviour warranting review",

	"build_cache_unconfined":   "build cache written outside $srcdir",
	"remote_source_unreviewed": "remote source archive not reviewed",
	"binary_data_unreviewed":   "binary data file not reviewed",
	"pkg_manager_deps_pinned":  "fetches its own deps, lockfile-pinned",
	"editor_rc_inert":          "inert editor rc left in the repository",
	"note":                     "note",
}

// perPackage lists checks that describe a property of the PACKAGE, not of one
// line, and must therefore be reported once however many times they are
// observed. The prompt already says so for remote_source_unreviewed; the model
// ignored it on logalize-bin and emitted the identical check twice (once for the
// source=() tarball, once for the leftover build artifacts), printing the same
// catalog paragraph twice under an OK verdict.
//
// Instructions are advice. This is the guarantee — the same reason resolveHedges
// and confineIncompleteScan live in Go rather than in the prompt.
//
// Deliberately restricted to info-tier checks. Collapsing by id at warning or
// critical tier would merge two genuinely distinct findings — two separate
// credential reads in one file are two findings, not one — and that loss is far
// worse than a repeated paragraph.
var perPackage = map[string]bool{
	"remote_source_unreviewed": true,
	"binary_data_unreviewed":   true,
	"build_cache_unconfined":   true,
	"pkg_manager_deps_pinned":  true,
	"note":                     false,
}

// collapsePerPackage reduces each perPackage check to a single triggered entry,
// keeping the longest note (the most informative one) and joining the distinct
// evidence snippets so nothing observed is silently dropped.
func collapsePerPackage(checks []Check) []Check {
	first := map[string]int{}
	out := make([]Check, 0, len(checks))
	for _, c := range checks {
		if !c.Triggered || !perPackage[c.ID] {
			out = append(out, c)
			continue
		}
		i, seen := first[c.ID]
		if !seen {
			first[c.ID] = len(out)
			out = append(out, c)
			continue
		}
		prev := out[i]
		// Join the notes rather than keeping one. Each observation says something
		// the other does not (which archive, which leftover artifact), and the
		// point of collapsing was to drop the repeated CATALOG text, not the
		// auditor's package-specific text.
		if n := strings.TrimSpace(c.Note); n != "" && !strings.Contains(prev.Note, n) {
			if strings.TrimSpace(prev.Note) == "" {
				prev.Note = n
			} else {
				prev.Note = strings.TrimRight(prev.Note, ". ") + ". " + n
			}
		}
		if e := strings.TrimSpace(c.Evidence); e != "" &&
			!strings.Contains(prev.Evidence, e) {
			if strings.TrimSpace(prev.Evidence) == "" {
				prev.Evidence = e
			} else {
				prev.Evidence += "  " + e
			}
		}
		if prev.File != c.File && c.File != "" && !strings.Contains(prev.File, c.File) {
			prev.File += ", " + c.File
		}
		out[i] = prev
	}
	return out
}

// severityRank orders severities for "worst wins" reduction.
var severityRank = map[string]int{"info": 0, "warning": 1, "critical": 2}

// deriveVerdict maps triggered checks to a verdict, findings, a deterministic
// confidence and a synthesized summary. The verdict is a pure function of which
// checks fired: any critical => MALICIOUS, else any warning => SUSPICIOUS, else
// OK. An unrecognised ID is recorded as info (no verdict impact) so a model that
// invents an ID cannot silently escalate or de-escalate — the catch-all IDs
// (other_critical/other_warning) are the sanctioned escape hatch.
// siblingOf pairs a critical check with the warning(s) that describe the same
// behaviour in its legitimate form. These are alternatives, not a scale: the
// question "is this curl|sh from a host with a claim to the package?" has one
// answer, and reporting both ids means the answer was not given.
// privilege_persistence has two siblings because it covers two primitives with
// distinct legitimate forms (a sudoers drop-in, a setcap grant).
var siblingOf = map[string][]string{
	"pipe_to_shell":              {"unpinned_upstream_installer"},
	"exfiltration":               {"telemetry"},
	"privilege_persistence":      {"sudoers_for_own_service", "setcap_for_own_binary"},
	"unrelated_pkg_manager_exec": {"pkg_manager_build_deps"},
}

// resolveHedges drops a critical check when its benign sibling was reported for
// the SAME file and evidence.
//
// Observed on 1panel-stable-bin: the model reported one curl|sh line twice —
// pipe_to_shell (critical) and unpinned_upstream_installer (warning) — with
// identical evidence, and the critical's own note conceded "even if the host
// belongs to the upstream vendor". That is a hedge, not two findings, and
// deriveVerdict resolves a hedge by taking the maximum, which is the wrong
// direction: the warning is the more specific claim and the one the model
// actually argued for.
//
// Instructions asking the model to pick one are advice. This is the guarantee,
// and it belongs in Go for the same reason the verdict floor does.
func resolveHedges(checks []Check) []Check {
	type key struct{ id, file, evidence string }
	present := map[key]bool{}
	for _, c := range checks {
		if c.Triggered {
			present[key{c.ID, c.File, c.Evidence}] = true
		}
	}
	out := make([]Check, 0, len(checks))
	for _, c := range checks {
		hedged := false
		for _, sib := range siblingOf[c.ID] {
			if !c.Static && c.Triggered && present[key{sib, c.File, c.Evidence}] {
				hedged = true // the model hedged; keep the specific claim
				break
			}
		}
		if hedged {
			continue
		}
		out = append(out, c)
	}
	return out
}

// armedTwin pairs a critical check with the warning that describes the same FILE
// in its unarmed form. These are the inverse of siblingOf: there the warning is
// the more specific claim (it asserts the host belongs to upstream), so the
// critical is dropped. Here the CRITICAL is the more specific claim — it asserts
// the trigger is armed, or that the hidden text is code — so the warning is the
// one that goes.
//
// Keyed by file rather than by (file, evidence): the two ids are answers about
// the same file, and the model quotes a different line for each (the folderOpen
// property for the armed form, the first line for the presence observation), so
// an evidence match would never fire.
var armedTwin = map[string][]string{
	"editor_exec_trigger":   {"editor_config_present", "editor_rc_inert"},
	"masqueraded_file_type": {"file_type_mismatch"},
}

// resolveArmedTwins drops the unarmed warning when the armed critical was
// reported for the same file. Both are true — a folderOpen task IS also a task
// definition — so this is not a contradiction to resolve but a redundancy to
// remove, and printing the weaker one next to the stronger one reads as
// disagreement.
func resolveArmedTwins(checks []Check) []Check {
	armed := map[string]bool{}
	for _, c := range checks {
		if !c.Triggered {
			continue
		}
		if _, ok := armedTwin[c.ID]; ok {
			armed[c.ID+"\x00"+c.File] = true
		}
	}
	out := make([]Check, 0, len(checks))
	for _, c := range checks {
		drop := false
		for crit, twins := range armedTwin {
			for _, twin := range twins {
				if c.ID == twin && c.Triggered && armed[crit+"\x00"+c.File] {
					drop = true
				}
			}
		}
		if !drop {
			out = append(out, c)
		}
	}
	return out
}

// archiveArtifact matches names whose contents an AUR repository never holds: a
// release archive fetched by source=(), or a package makepkg itself produced.
// Deliberately NOT listed: .install, .hook, .patch, .diff, .sh — those are the
// reviewable scripts incomplete_scan exists for, and they must keep blocking.
var archiveArtifact = regexp.MustCompile(`(?i)\.(?:pkg\.tar\.[a-z0-9]+|tar\.(?:gz|xz|bz2|zst|lz)|tgz|txz|zip|whl|crate|gem|jar|7z|rar|appimage|deb|rpm)(?:$|[^a-z0-9])`)

// confineIncompleteScan remaps an incomplete_scan finding to the info-tier
// remote_source_unreviewed when the thing not supplied is a downloaded archive
// or a built package rather than a script.
//
// The prompt tells the model incomplete_scan is for scripts and says "trigger
// this whenever it happens". Those two instructions conflict for a sdist, and
// the model resolved the conflict toward triggering: python-pyhanko-certvalidator
// was blocked because pyhanko_certvalidator-0.32.0.tar.gz "was not supplied for
// review", and a stale python-pyhanko-0.36.2-1-any.pkg.tar.zst blocked its
// sibling the same way. Neither is a finding about the package.
//
// Instructions are advice; this is the guarantee, for the same reason
// resolveHedges and the verdict floor live in Go. Reference resolution for files
// that genuinely SHOULD be in the repository is already owned by REF-001/REF-004
// in internal/rules, which resolve source=() with variable substitution instead
// of by eye — so nothing is lost by narrowing the model's version of the check.
func confineIncompleteScan(checks []Check) []Check {
	out := make([]Check, 0, len(checks))
	for _, c := range checks {
		if !c.Static && c.ID == "incomplete_scan" && c.Triggered &&
			(archiveArtifact.MatchString(c.File) || archiveArtifact.MatchString(c.Evidence)) {
			c.ID = "remote_source_unreviewed"
		}
		out = append(out, c)
	}
	return out
}

// confinePinnedDeps downgrades pkg_manager_build_deps to the info-tier
// pkg_manager_deps_pinned when anything in the checklist established that the
// build's dependency fetch is pinned to a lockfile.
//
// Unlike resolveHedges this is PACKAGE-scoped, not (file, evidence)-scoped, and
// the asymmetry is deliberate: a sibling pair is two readings of one line, so
// matching on the line is right. Pinning is not a property of a line. `cargo
// build --locked` in build() governs a fetch written anywhere in the PKGBUILD,
// because makepkg runs every function in one process — and the pinning signal
// usually arrives from DEP-001 in the rules layer, whose snippet will never
// match the model's evidence string for the fetch it is talking about.
//
// The downgrade only ever runs in this direction. A pinned fetch is still a
// network fetch outside source=() and is still reported; it just does not block,
// because "npm ran" is true of an entire ecosystem while "npm resolved semver
// ranges at build time" is the part that let the Atomic Arch packages swap what
// compiled. If the model ALSO reported unrelated_pkg_manager_exec, that is a
// critical claim about a different question (whose dependencies these are) and
// is untouched here — pinning a fetch to a lockfile says nothing about whether
// the thing being fetched belongs to this project.
func confinePinnedDeps(checks []Check) []Check {
	pinned := false
	for _, c := range checks {
		if c.ID == "pkg_manager_deps_pinned" && c.Triggered {
			pinned = true
			break
		}
	}
	if !pinned {
		return checks
	}
	out := make([]Check, 0, len(checks))
	for _, c := range checks {
		if c.ID == "pkg_manager_build_deps" && c.Triggered {
			c.ID = "pkg_manager_deps_pinned"
		}
		out = append(out, c)
	}
	return out
}

func deriveVerdict(checks []Check) (verdict string, findings []Finding, confidence float64, summary string) {
	checks = collapsePerPackage(confinePinnedDeps(confineIncompleteScan(
		resolveArmedTwins(resolveHedges(checks)))))
	var nCrit, nWarn, nInfo, nFloor int
	for _, c := range checks {
		if !c.Triggered {
			continue
		}
		def, ok := checkCatalog[c.ID]
		if !ok {
			def = checkDef{Severity: "info", Desc: "Unrecognised check id '" + c.ID + "' (recorded, no verdict impact)"}
		}
		switch def.Severity {
		case "critical":
			nCrit++
			if c.Static {
				nFloor++
			}
		case "warning":
			nWarn++
		default:
			nInfo++
		}
		note := strings.TrimSpace(c.Note)
		why := def.Desc
		if note != "" {
			why = def.Desc + " — " + note
		}
		label := checkLabel[c.ID]
		if label == "" {
			label = c.ID
		}
		findings = append(findings, Finding{
			File:     c.File,
			Severity: def.Severity,
			Quote:    c.Evidence,
			Why:      why,
			ID:       c.ID,
			Label:    label,
			Note:     note,
		})
	}
	// Stable ordering: severity desc, then id/file, so output is byte-identical
	// regardless of the order the model listed the checks.
	sort.SliceStable(findings, func(i, j int) bool {
		if severityRank[findings[i].Severity] != severityRank[findings[j].Severity] {
			return severityRank[findings[i].Severity] > severityRank[findings[j].Severity]
		}
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		return findings[i].Why < findings[j].Why
	})

	switch {
	case nCrit > 0:
		verdict = "MALICIOUS"
	case nWarn > 0:
		verdict = "SUSPICIOUS"
	default:
		verdict = "OK"
	}
	confidence = deriveConfidence(verdict, nCrit, nWarn, nFloor)
	summary = synthSummary(verdict, nCrit, nWarn, nInfo)
	return verdict, findings, confidence, summary
}

// deriveConfidence returns a deterministic confidence consistent with
// TrustScore's convention (for OK, higher = safer; for SUSPICIOUS/MALICIOUS,
// higher = more certain it is bad). It depends only on which findings fired,
// so it never wanders between runs.
//
// For a blocking verdict it grades the KIND of evidence, not just its count,
// so the number answers "could be" versus "certain":
//
//	99      a non-overridable rule fired: a behaviour with no benign form
//	85–95   critical findings judged by the model
//	55–80   warnings only: worth reviewing, not evidence of fraud
//
// The bands are a chosen scale, not a measured probability; nothing in
// aurscan is calibrated against a labelled corpus, and the README says so.
func deriveConfidence(verdict string, nCrit, nWarn, nFloor int) float64 {
	clamp := func(v, lo, hi int) int {
		if v < lo {
			return lo
		}
		if v > hi {
			return hi
		}
		return v
	}
	switch verdict {
	case "OK":
		// Info findings never change the verdict, and they no longer change
		// this either. Lowering OK to 80 whenever one was present made the
		// number track "a note was printed" — remote_source_unreviewed on most
		// packages — and read as "one in five of these may be malicious".
		// The terminal shows coverage for OK instead of a percentage; this
		// value survives only for --score and --json.
		return 95
	case "SUSPICIOUS":
		return float64(clamp(55+10*(nWarn-1), 55, 80))
	case "MALICIOUS":
		if nFloor > 0 {
			return 99
		}
		return float64(clamp(85+5*(nCrit-1), 85, 95))
	}
	return 50
}

// synthSummary builds a one-line, deterministic summary from the counts. Using a
// synthesized summary rather than free model prose removes the last source of
// run-to-run cosmetic drift (HaleTom: "minor warnings shown or not shown").
func synthSummary(verdict string, nCrit, nWarn, nInfo int) string {
	plural := func(n int, s string) string {
		if n == 1 {
			return fmt.Sprintf("%d %s", n, s)
		}
		return fmt.Sprintf("%d %ss", n, s)
	}
	// The verb has to agree with the subject. "1 critical finding indicate
	// malicious behaviour" is the first line of an accusation, and a scanner
	// that cannot conjugate is not one anybody reads twice.
	verb := func(n int, singular, plural string) string {
		if n == 1 {
			return singular
		}
		return plural
	}
	switch verdict {
	case "OK":
		if nInfo == 0 {
			return "No suspicious behaviour found beyond normal makepkg operation."
		}
		return fmt.Sprintf("No suspicious behaviour; %s noted for context.", plural(nInfo, "informational item"))
	case "SUSPICIOUS":
		return fmt.Sprintf("%s %s review before building.",
			capitalize(plural(nWarn, "warning-level finding")),
			verb(nWarn, "warrants", "warrant"))
	case "MALICIOUS":
		parts := plural(nCrit, "critical finding")
		n := nCrit
		if nWarn > 0 {
			parts += " and " + plural(nWarn, "warning")
			n += nWarn
		}
		return fmt.Sprintf("%s %s malicious behaviour; do not build.",
			capitalize(parts), verb(n, "indicates", "indicate"))
	}
	return ""
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
