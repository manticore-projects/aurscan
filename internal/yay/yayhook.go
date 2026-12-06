package yay

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// yay v13 introduced Lua hooks. aurscan registers an AURPostDownload hook,
// which runs after `makepkg --verifysource` (PKGBUILD repo + downloaded sources
// present) and before any build or install. The hook shells out to
// `aurscan --prebuild <dir>` and aborts the install on a non-zero exit, reusing
// the exact same gate (including the /dev/tty prompt) as the paru PreBuildCommand
// integration. AURPostDownload is preferred over AURPreInstall because it lets
// the scanner see the fetched sources, not just the build script.

const (
	yayHookBegin = "-- >>> aurscan begin (managed block; do not edit by hand)"
	yayHookEnd   = "-- <<< aurscan end"
	minYayMajor  = 13
)

// userYayInitLua is the init.lua path yay loads (XDG first, then ~/.config).
func userYayInitLua() string {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "yay", "init.lua")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".config", "yay", "init.lua")
	}
	return ""
}

// yayVersionCmd is overridable in tests.
var yayVersionCmd = func() (string, error) {
	out, err := exec.Command("yay", "--version").Output()
	return string(out), err
}

var reYayVer = regexp.MustCompile(`v?(\d+)\.\d+`)

// yayMajor returns yay's major version, or 0 if it cannot be determined.
func yayMajor() int {
	out, err := yayVersionCmd()
	if err != nil {
		return 0
	}
	m := reYayVer.FindStringSubmatch(out)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// DetectWrapperAlias reports, read-only, whether the user appears to have an
// alias/function mapping `helper` to aurscan's `wrapper` (e.g. yay->syay) in a
// common shell config. It never edits anything; it exists only so the install
// commands can hint that an old wrapper alias is now redundant. Returns the
// first matching file and true, or "" and false.
func DetectWrapperAlias(helper, wrapper string) (string, bool) {
	home, _ := os.UserHomeDir()
	cfg := os.Getenv("XDG_CONFIG_HOME")
	if cfg == "" && home != "" {
		cfg = filepath.Join(home, ".config")
	}
	var cands []string
	if cfg != "" {
		cands = append(cands,
			filepath.Join(cfg, "fish", "functions", helper+".fish"), // funcsave yay
			filepath.Join(cfg, "fish", "config.fish"),
		)
	}
	if home != "" {
		cands = append(cands,
			filepath.Join(home, ".bashrc"),
			filepath.Join(home, ".zshrc"),
			filepath.Join(home, ".bash_aliases"),
			filepath.Join(home, ".aliases"),
		)
	}
	re := regexp.MustCompile(`\b` + regexp.QuoteMeta(wrapper) + `\b`)
	for _, p := range cands {
		if data, err := os.ReadFile(p); err == nil && re.Match(data) {
			return p, true
		}
	}
	return "", false
}

// yayHookLua renders the managed Lua block. self is the absolute aurscan path.
//
// Two autocmds:
//   - AURPostDownload runs the build-time gate on each package. It is the one
//     that blocks; AURSCAN_HELPER=yay tells --prebuild the skip half below is
//     installed, so offering [s]kip there is honest.
//   - UpgradeSelect applies recorded skips before anything is downloaded, and
//     with AURSCAN_SELECT_SCAN=1 scans the AUR upgrades up front so a flagged
//     one can be skipped in the same run (#94). aurscan writes the names to
//     exclude to a temp file: io.popen in yay's Lua discards the child's
//     stderr and stdin, os.execute keeps the terminal for the prompt.
//     Only "aur" and "devel" entries are passed; repository upgrades are not
//     aurscan's business.
func yayHookLua(self string) string {
	// self comes from os.Executable(); it is %q-quoted into a Lua string and
	// shell-quoted at runtime by shq(), like every other argument.
	return yayHookBegin + "\n" + strings.ReplaceAll(`-- aurscan: scan each AUR package (PKGBUILD + downloaded sources) before install,
-- and leave out upgrades you chose to skip.
local aurscan_bin = @SELF@
local function aurscan_shq(s) return "'" .. tostring(s):gsub("'", "'\\''") .. "'" end

yay.create_autocmd("AURPostDownload", {
  desc = "aurscan pre-build malware scan",
  callback = function(event)
    local cmd = "AURSCAN_HELPER=yay " .. aurscan_shq(aurscan_bin) .. " --prebuild " .. aurscan_shq(event.data.dir)
    if os.execute(cmd) ~= 0 then
      yay.abort(event.match .. ": blocked by aurscan")
    end
  end,
})

yay.create_autocmd("UpgradeSelect", {
  desc = "aurscan: leave out skipped upgrades",
  callback = function(event)
    local args = {}
    for _, u in ipairs(event.data.upgrades) do
      if u.repository == "aur" or u.repository == "devel" then
        table.insert(args, aurscan_shq(u.name) .. " " .. aurscan_shq(u.base) .. " " .. aurscan_shq(u.remote_version))
      end
    end
    if #args == 0 then return nil end
    local out = os.tmpname()
    local rc = os.execute(aurscan_shq(aurscan_bin) .. " --upgrade-select " .. aurscan_shq(out) .. " " .. table.concat(args, " "))
    local exclude = {}
    local f = io.open(out, "r")
    if f then
      for line in f:lines() do
        if line ~= "" then table.insert(exclude, line) end
      end
      f:close()
    end
    os.remove(out)
    if rc ~= 0 then yay.abort("upgrade stopped at aurscan's prompt") end
    if #exclude > 0 then return { exclude = exclude } end
    return nil
  end,
})
`, "@SELF@", strconv.Quote(self)) + yayHookEnd
}

// InstallYayHook writes the AURPostDownload hook into the user's init.lua,
// preserving any existing content. Idempotent. Returns the path written and the
// detected yay major version (0 if yay is absent/old, in which case the caller
// should warn that syay is the right integration for pre-v13 yay).
func InstallYayHook() (string, int, error) {
	path := userYayInitLua()
	if path == "" {
		return "", 0, fmt.Errorf("cannot determine user config dir")
	}
	major := yayMajor()

	self, _ := os.Executable()
	if self == "" {
		self = "aurscan"
	}
	block := yayHookLua(self)

	existing := ""
	if data, err := os.ReadFile(path); err == nil {
		existing = string(data)
	}
	if strings.Contains(existing, yayHookBegin) {
		// Replace the managed block in place (keeps user content, updates path).
		existing = stripYayBlock(existing)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", major, err
	}
	var b strings.Builder
	b.WriteString(strings.TrimRight(existing, "\n"))
	if b.Len() > 0 {
		b.WriteString("\n\n")
	}
	b.WriteString(block)
	b.WriteString("\n")
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		return "", major, err
	}
	return path, major, nil
}

// UninstallYayHook removes the managed block. Returns path, whether it changed.
func UninstallYayHook() (string, bool, error) {
	path := userYayInitLua()
	if path == "" {
		return "", false, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return path, false, nil // nothing to remove
	}
	s := string(data)
	if !strings.Contains(s, yayHookBegin) {
		return path, false, nil
	}
	out := strings.TrimRight(stripYayBlock(s), "\n") + "\n"
	if strings.TrimSpace(out) == "" {
		// File now empty: remove it so yay falls back to no init.lua.
		if err := os.Remove(path); err != nil {
			return path, false, err
		}
		return path, true, nil
	}
	return path, true, os.WriteFile(path, []byte(out), 0o644)
}

// stripYayBlock removes the managed block (inclusive of its markers).
func stripYayBlock(s string) string {
	lines := strings.Split(s, "\n")
	var out []string
	inBlock := false
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == yayHookBegin {
			inBlock = true
			continue
		}
		if t == yayHookEnd {
			inBlock = false
			continue
		}
		if !inBlock {
			out = append(out, ln)
		}
	}
	return strings.Join(out, "\n")
}
