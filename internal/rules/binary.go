package rules

// Binary files and committed archives.
//
// A binary file the scanner cannot read used to be recorded as OMITTED, and the
// prompt tells the model an omitted file makes the review incomplete. That is
// right for a file that could hold behaviour and wrong for one that cannot:
// openssl-1.1 was blocked as SUSPICIOUS because five DER test vectors of 190 to
// 558 bytes, committed inside three .tar files, "were not supplied" — while the
// 15 MB upstream tarball, also unread, is info-tier and never blocks. The rule
// held a 193-byte data file to a stricter standard than a whole source release.
//
// So binary content is now classified rather than dropped:
//
//   - committed .tar / .tar.gz / .tgz archives are expanded in memory (nothing
//     touches the disk) into <archive>!/<member> entries, each classified the
//     same way as a loose file;
//   - a binary that is not executable, carries no program signature and is not
//     itself an archive is INERT DATA: recorded with its size and mode, shown
//     to the model as data, and reported at info tier;
//   - anything else — an executable bit, an ELF/PE/Mach-O/script/class
//     signature, a nested or compressed archive, a link — stays OMITTED, which
//     keeps blocking exactly as before.
//
// Inert is a claim about what the file IS, not about what the package does
// with it. A PKGBUILD that installs a data file into a bin directory or runs it
// is reviewable text, and the prompt tells the model that case still triggers
// incomplete_scan.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"path"
	"strings"
)

// signatures that make a binary NOT inert: programs, and containers that can
// carry programs. Checked as prefixes, plus the tar magic at offset 257.
var nonInertMagic = []struct {
	magic, kind string
}{
	{"\x7fELF", "ELF executable"},
	{"#!", "script"},
	{"MZ", "PE executable"},
	{"\xfe\xed\xfa\xce", "Mach-O"}, {"\xfe\xed\xfa\xcf", "Mach-O"},
	{"\xce\xfa\xed\xfe", "Mach-O"}, {"\xcf\xfa\xed\xfe", "Mach-O"},
	{"\xca\xfe\xba\xbe", "Mach-O fat / Java class"},
	{"\x00asm", "WebAssembly"},
	{"dex\n", "Dalvik"},
	{"PK\x03\x04", "zip/jar"},
	{"\x1f\x8b", "gzip"},
	{"BZh", "bzip2"},
	{"\xfd7zXZ\x00", "xz"},
	{"\x28\xb5\x2f\xfd", "zstd"},
	{"\x04\x22\x4d\x18", "lz4"},
	{"7z\xbc\xaf\x27\x1c", "7z"},
	{"Rar!", "rar"},
	{"!<arch>", "ar archive"},
	{"\xed\xab\xee\xdb", "rpm"},
	{"MSCF", "cab"},
}

// nonInertKind returns why data is not inert, or "".
func nonInertKind(data []byte) string {
	for _, m := range nonInertMagic {
		if bytes.HasPrefix(data, []byte(m.magic)) {
			return m.kind
		}
	}
	if len(data) >= 262 && string(data[257:262]) == "ustar" {
		return "tar archive"
	}
	return ""
}

// ClassifyBinary returns the marker for a binary file that failed the text
// test: inert data with a trusted description, or OmittedContent.
func ClassifyBinary(data []byte, mode int64) string {
	if mode&0o111 != 0 {
		return OmittedContent
	}
	if nonInertKind(data) != "" {
		return OmittedContent
	}
	return fmt.Sprintf("%s%d bytes, mode %04o, not executable, no program or archive signature",
		binaryDataPrefix, len(data), mode&0o7777)
}

// IsExpandableArchive reports whether a file name is an archive format the
// collectors expand.
func IsExpandableArchive(name string) bool {
	n := strings.ToLower(name)
	return strings.HasSuffix(n, ".tar") || strings.HasSuffix(n, ".tar.gz") || strings.HasSuffix(n, ".tgz")
}

// Bounds for archive expansion.
const (
	MaxArchiveBytes   = 1 << 20 // committed archive size accepted for expansion
	maxDecompressed   = 4 << 20 // gzip output cap (bomb guard)
	maxArchiveMembers = 500
)

// ExpandArchive reads a committed .tar/.tar.gz/.tgz in memory and returns its
// members as file-set entries keyed <name>!/<member>: text members as their
// content, binaries classified by ClassifyBinary, links and oversized members
// as OmittedContent. budget is the remaining aggregate text allowance and is
// decremented by the text kept. ok is false when the archive cannot be read
// at all; the caller then records the archive itself as omitted.
func ExpandArchive(name string, data []byte, maxMember int, budget *int) (map[string]string, bool) {
	var r io.Reader = bytes.NewReader(data)
	n := strings.ToLower(name)
	if strings.HasSuffix(n, ".tar.gz") || strings.HasSuffix(n, ".tgz") {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return nil, false
		}
		defer gz.Close()
		r = io.LimitReader(gz, maxDecompressed)
	}
	tr := tar.NewReader(r)
	out := map[string]string{}
	for count := 0; ; count++ {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false
		}
		// Labels only; never used as a filesystem path. Cleaning against "/"
		// removes ".." so a member cannot name itself into the top level.
		rel := strings.TrimPrefix(path.Clean("/"+hdr.Name), "/")
		if rel == "" || hdr.Typeflag == tar.TypeDir {
			continue
		}
		key := name + ArchiveSep + rel
		if count >= maxArchiveMembers {
			out[key] = OmittedContent
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			// A symlink or hard link resolves on extraction, possibly outside
			// the source tree. Not data; not reviewable here.
			out[key] = OmittedContent
			continue
		}
		if hdr.Size > int64(maxMember) {
			out[key] = OmittedContent
			continue
		}
		body, err := io.ReadAll(io.LimitReader(tr, int64(maxMember)+1))
		if err != nil {
			return nil, false
		}
		if text, ok := TextContent(rel, body); ok {
			if *budget < len(body) {
				out[key] = OmittedContent
				continue
			}
			*budget -= len(body)
			out[key] = text
			continue
		}
		out[key] = ClassifyBinary(body, hdr.Mode)
	}
	return out, true
}

// AddCollected records one repository file in a collector's file set: text as
// text, a committed archive expanded into its members, any other binary
// classified as inert data or omitted. total and maxTotal are the collector's
// aggregate text budget, shared with archive members.
func AddCollected(files map[string]string, rel string, data []byte, mode int64, maxMember int, total *int, maxTotal int) {
	if IsExpandableArchive(rel) && len(data) <= MaxArchiveBytes {
		budget := maxTotal - *total
		if members, ok := ExpandArchive(rel, data, maxMember, &budget); ok {
			for k, v := range members {
				files[k] = v
			}
			*total = maxTotal - budget
			files[rel] = ArchiveContent
			return
		}
		files[rel] = OmittedContent
		return
	}
	if len(data) > maxMember {
		files[rel] = OmittedContent
		return
	}
	if text, ok := TextContent(rel, data); ok {
		files[rel] = text
		*total += len(data)
		return
	}
	files[rel] = ClassifyBinary(data, mode)
}

// CollectSizeOK reports whether a file of size bytes may be read at all:
// within the per-file cap, or an expandable archive within its own cap.
func CollectSizeOK(rel string, size int64, maxMember int) bool {
	if IsExpandableArchive(rel) {
		return size <= MaxArchiveBytes
	}
	return size <= int64(maxMember)
}
