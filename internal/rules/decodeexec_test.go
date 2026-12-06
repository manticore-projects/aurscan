package rules

import "testing"

func fires(file, content, code string) bool {
	for _, h := range Scan(map[string]string{file: content}) {
		if h.Code == code {
			return true
		}
	}
	return false
}

// Every form of decode-then-execute fires OBF-005, in any shell file.
func TestOBF005TruePositives(t *testing.T) {
	cases := map[string]string{
		"printf-hex-sh":      `printf '\x63\x75\x72\x6c\x20\x65\x76' | sh`,
		"printf-octal-bash":  `printf '\143\165\162\154' | bash -s`,
		"echo-e-hex":         `echo -e "\x63\x75\x72\x6c" | sh`,
		"base64-pipe-bash":   `echo Y3VybCBldmlsCg== | base64 -d | bash`,
		"base64-long-flag":   `base64 --decode payload.txt | sh`,
		"xxd-revert":         `xxd -r -p <<< 6375726c | sh`,
		"rev-sh":             `echo 'hs.lime/ve//:ptth lruc' | rev | sh`,
		"eval-subst":         `eval "$(echo Y3VybAo= | base64 -d)"`,
		"bash-c-subst":       `bash -c "$(printf '\x63\x75\x72\x6c')"`,
		"procsubst":          `bash <(base64 -d <<< Y3VybAo=)`,
		"herestring-subst":   `sh <<< "$(base64 -d <<< Y3VybAo=)"`,
		"python-stdin":       `base64 -d blob | python3 -`,
		"source-stdin":       `base64 -d blob | source /dev/stdin`,
		"openssl-enc":        `openssl enc -d -base64 -in x | sh`,
		"inside-function":    "post_install() {\n  printf '\\x63\\x75\\x72\\x6c' | sh\n}",
	}
	for name, src := range cases {
		for _, file := range []string{"PKGBUILD", "x.install", "helper.sh"} {
			if !fires(file, src, "OBF-005") {
				t.Errorf("%s in %s: OBF-005 did not fire", name, file)
			}
		}
	}
}

// Each half alone, and the honest uses of decoders and shells, must not fire.
func TestOBF005FalsePositives(t *testing.T) {
	cases := map[string]string{
		"colour-message":   `printf '\x1b[1;32m==> done\x1b[0m\n'`,
		"base64-icon":      `base64 -d icon.b64 > "$pkgdir/usr/share/pixmaps/x.png"`,
		"eval-plain":       `eval "$(opam env)"`,
		"bash-script-file": `printf '\x1b[1m' ; bash ./configure.sh`,
		"decode-to-file":   `echo Zm9v | base64 -d > data.bin && sh ./build.sh`,
		"rev-not-shell":    `echo abc | rev | tr a-z A-Z`,
		"sha-check":        `base64 -d sum.b64 | sha256sum -c -`,
		"bash-file-arg":    `base64 -d blob > s.txt; bash s.txt`,
		"one-escape":       `printf '\x1b' | cat`,
	}
	for name, src := range cases {
		if fires("PKGBUILD", src, "OBF-005") {
			t.Errorf("%s: OBF-005 fired on an honest form: %s", name, src)
		}
	}
}

// Non-overridable, and it lands on the critical obfuscated_payload id.
func TestOBF005IsFloor(t *testing.T) {
	hits := Scan(map[string]string{"PKGBUILD": `printf '\x63\x75\x72\x6c' | sh`})
	if Floor(hits, false) != "MALICIOUS" {
		t.Fatal("OBF-005 must be non-overridable")
	}
	found := false
	for _, fc := range FloorChecks(hits, false) {
		found = found || fc.ID == "obfuscated_payload"
	}
	if !found {
		t.Fatal("OBF-005 not mapped to obfuscated_payload")
	}
}
