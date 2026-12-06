package rules

import "strings"

// Omitted files.
//
// A collector (CollectDir, FetchSnapshot) does not always supply every file in
// a package: some exceed the per-file cap, some fail the text test, and once
// the aggregate cap is reached the remainder are skipped entirely. openssl-1.1
// carries 41 patches totalling 382 KB, so the tail of that list never reaches
// the scanner.
//
// Before this existed, such a file was simply absent, and absent is
// indistinguishable from "not in the repository". Two things went wrong as a
// result. REF-004 reported the scanner's own truncation as a missing source —
// a finding about aurscan dressed up as a finding about the package. And more
// seriously, the auditor prompt asserted that the supplied file list was
// exhaustive, which on such a package is false: a payload in the 41st patch
// would be reviewed by a model that had been told it saw everything.
//
// So a skipped file is now RECORDED rather than dropped. It appears in the file
// set with OmittedContent as its content, which means:
//
//   - reference resolution finds it, so REF-004 stays quiet about a file that
//     is present in the repository;
//   - the pattern rules skip it, since there is nothing to match;
//   - the prompt lists it separately as NOT reviewed, so the model's picture of
//     its own coverage is accurate.
//
// The marker begins with a NUL so it can never collide with real file content:
// every collector goes through TextContent, which never returns a NUL.
const OmittedContent = "\x00aurscan:omitted"

// ArtifactContent marks a file that sits in a local BUILD DIRECTORY because
// makepkg put it there — a remote source=() download, or a package makepkg
// built — rather than because the AUR repository contains it.
//
// It is a separate marker, not a flavour of OmittedContent, because the two
// say opposite things to the auditor. "Present but not supplied" means the
// repository holds a file nobody reviewed, which is a gap in the review. A
// downloaded release tarball is not in the repository at all: listing it under
// that heading made the model report jbr_jcef-….tar.gz as "present in the
// repository", a false statement about the package that no AUR snapshot of it
// would ever support.
//
// IsOmitted is true for it as well, so every content rule skips it exactly as
// it skips an omitted file. Only the prompt tells the two apart.
const ArtifactContent = "\x00aurscan:artifact"

// markerPrefix starts every marker. Real content never starts with a NUL:
// collectors reject or rewrite NULs before this point (TextContent, isTexty).
const markerPrefix = "\x00aurscan:"

// IsOmitted reports whether a file's content is a marker rather than the file
// itself — an omission, a makepkg artifact, binary data or an expanded
// archive. Every content rule skips such a file; only the prompt tells the
// kinds apart.
func IsOmitted(content string) bool {
	return strings.HasPrefix(content, markerPrefix)
}

// binaryDataPrefix marks a binary file judged inert by ClassifyBinary. The
// rest of the marker is a short trusted description (size, mode, kind) for
// the prompt.
const binaryDataPrefix = markerPrefix + "data "

// IsBinaryData reports whether a file was recorded as inert binary data.
func IsBinaryData(content string) bool { return strings.HasPrefix(content, binaryDataPrefix) }

// BinaryDataMeta returns the trusted description recorded for a data file.
func BinaryDataMeta(content string) string { return strings.TrimPrefix(content, binaryDataPrefix) }

// ArchiveContent marks a committed archive whose members were expanded into
// the file set as <archive>!/<member>.
const ArchiveContent = markerPrefix + "archive"

// IsArchive reports whether a file is an expanded archive.
func IsArchive(content string) bool { return content == ArchiveContent }

// ArchiveSep joins an archive's name to a member path. A real repository
// file name containing "!/" is not something git or makepkg produce, and the
// separator keeps members out of reference resolution (see hasFile).
const ArchiveSep = "!/"

// IsArchiveMember reports whether a file-set key names an archive member.
func IsArchiveMember(name string) bool { return strings.Contains(name, ArchiveSep) }

// IsArtifact reports whether a file was recorded as a makepkg artifact (a
// downloaded source or a built package) rather than a repository file.
func IsArtifact(content string) bool { return content == ArtifactContent }

// nulMark replaces NUL bytes kept in a file's text. U+2400 SYMBOL FOR NULL is
// unambiguous to a reader and, unlike a literal NUL, can never begin one of
// the markers above.
const nulMark = "␀"

// TextContent decides whether a collected file is text, and returns the text
// to scan. It is the one binary test every collector uses.
//
// A NUL in the first 4 KB still means binary — except in a patch. Upstream
// fixes that add binary test fixtures sometimes carry those bytes raw inside
// an otherwise ordinary unified diff: openssl-1.1's CVE-2024-0727-2.patch has
// three such lines, and the whole patch was reported as unread. Dropping a
// readable patch because of a few fixture bytes made the review LESS complete,
// so a file named *.patch / *.diff that has the shape of a diff is kept, with
// each NUL shown as U+2400. Nothing can hide in a replaced NUL; every other
// byte reaches the auditor unchanged.
//
// A NUL past the first 4 KB of any other text file is replaced the same way,
// rather than passed through raw as before.
func TextContent(name string, data []byte) (string, bool) {
	head := data
	if len(head) > 4096 {
		head = head[:4096]
	}
	if bytesContainNUL(head) && !looksLikeDiff(name, data) {
		return "", false
	}
	if !bytesContainNUL(data) {
		return string(data), true
	}
	return strings.ReplaceAll(string(data), "\x00", nulMark), true
}

func bytesContainNUL(b []byte) bool {
	for _, c := range b {
		if c == 0 {
			return true
		}
	}
	return false
}

// looksLikeDiff requires both the name and the content: a .patch that is not
// a diff, or a diff-shaped file under another name, gets no exemption.
func looksLikeDiff(name string, data []byte) bool {
	base := name
	if i := strings.LastIndexByte(base, '/'); i >= 0 {
		base = base[i+1:]
	}
	if !strings.HasSuffix(base, ".patch") && !strings.HasSuffix(base, ".diff") {
		return false
	}
	s := string(data)
	return strings.Contains(s, "\n+++ ") && (strings.HasPrefix(s, "--- ") || strings.Contains(s, "\n--- "))
}
