package windows

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// AuthenticodeInfo holds synthetic digital signature metadata returned by Get-AuthenticodeSignature.
type AuthenticodeInfo struct {
	Subject      string `json:"subject" yaml:"subject"`
	Issuer       string `json:"issuer,omitempty" yaml:"issuer,omitempty"`
	SerialNumber string `json:"serial_number,omitempty" yaml:"serial_number,omitempty"`
	Thumbprint   string `json:"thumbprint,omitempty" yaml:"thumbprint,omitempty"`
	Status       string `json:"status,omitempty" yaml:"status,omitempty"` // Valid | NotSigned | UnknownError
}

// PEVersionInfo specifies metadata embedded into a synthetic Win32 PE binary's VS_VERSIONINFO resource.
// Security scanners read this exact resource over SMB (C$/ADMIN$) to verify patch levels.
type PEVersionInfo struct {
	FileVersion      string            `json:"file_version" yaml:"file_version"` // e.g. "10.0.19045.3636"
	ProductVersion   string            `json:"product_version,omitempty" yaml:"product_version,omitempty"`
	CompanyName      string            `json:"company_name,omitempty" yaml:"company_name,omitempty"`
	FileDescription  string            `json:"file_description,omitempty" yaml:"file_description,omitempty"`
	InternalName     string            `json:"internal_name,omitempty" yaml:"internal_name,omitempty"`
	OriginalFilename string            `json:"original_filename,omitempty" yaml:"original_filename,omitempty"`
	ProductName      string            `json:"product_name,omitempty" yaml:"product_name,omitempty"`
	LegalCopyright   string            `json:"legal_copyright,omitempty" yaml:"legal_copyright,omitempty"`
	Comments         string            `json:"comments,omitempty" yaml:"comments,omitempty"`
	LegalTrademarks  string            `json:"legal_trademarks,omitempty" yaml:"legal_trademarks,omitempty"`
	SpecialBuild     string            `json:"special_build,omitempty" yaml:"special_build,omitempty"`
	PrivateBuild     string            `json:"private_build,omitempty" yaml:"private_build,omitempty"`
	Arch             string            `json:"arch,omitempty" yaml:"arch,omitempty"`           // x64 (default) | x86 (PE32)
	Timestamp        string            `json:"timestamp,omitempty" yaml:"timestamp,omitempty"` // RFC3339 or Unix seconds
	ExtraStrings     []string          `json:"extra_strings,omitempty" yaml:"extra_strings,omitempty"`
	Authenticode     *AuthenticodeInfo `json:"authenticode,omitempty" yaml:"authenticode,omitempty"`
	IsDLL            bool              `json:"is_dll,omitempty" yaml:"is_dll,omitempty"`
}

// ArchiveArtifact describes a generic ZIP-compatible archive (.zip, .jar, .war, .ear, .whl, .egg, .vsix, .xpi).
type ArchiveArtifact struct {
	Entries        map[string]string           `json:"entries,omitempty" yaml:"entries,omitempty"`
	EntriesBase64  map[string]string           `json:"entries_base64,omitempty" yaml:"entries_base64,omitempty"`
	NestedArchives map[string]*ArchiveArtifact `json:"nested_archives,omitempty" yaml:"nested_archives,omitempty"`
}

// JARArtifact specifies metadata for a synthetic ZIP/JAR archive (e.g., for Log4j artifact hunting).
type JARArtifact struct {
	Title             string `json:"title,omitempty" yaml:"title,omitempty"`
	Version           string `json:"version" yaml:"version"`
	Vendor            string `json:"vendor,omitempty" yaml:"vendor,omitempty"`
	GroupID           string `json:"group_id,omitempty" yaml:"group_id,omitempty"`
	ArtifactID        string `json:"artifact_id,omitempty" yaml:"artifact_id,omitempty"`
	IncludeJndiLookup bool   `json:"include_jndi_lookup,omitempty" yaml:"include_jndi_lookup,omitempty"`
}

// GeneratePEStub synthesizes a minimal, standards-compliant PE32 (x86) or PE32+ (AMD64) binary
// containing a real .rsrc section (Win32 RT_VERSION / VS_VERSIONINFO) and an optional .rdata
// section when ExtraStrings are configured. Both Go's debug/pe parser and credentialed scanners parse it cleanly.
func GeneratePEStub(info PEVersionInfo) []byte {
	if info.FileVersion == "" {
		info.FileVersion = "10.0.19045.3636"
	}
	if info.ProductVersion == "" {
		info.ProductVersion = info.FileVersion
	}
	if info.CompanyName == "" {
		info.CompanyName = "Microsoft Corporation"
	}
	if info.ProductName == "" {
		info.ProductName = "Microsoft Windows Operating System"
	}
	if info.FileDescription == "" {
		info.FileDescription = info.OriginalFilename
	}
	if info.InternalName == "" {
		info.InternalName = info.OriginalFilename
	}

	is32 := strings.EqualFold(strings.TrimSpace(info.Arch), "x86") || strings.EqualFold(strings.TrimSpace(info.Arch), "i386")

	const (
		dosHeaderSize  = 0x80 // PE header starts at 0x80
		peSigSize      = 4
		coffHeaderSize = 20
		secHeaderSize  = 40
		headersRawSize = 0x200
		rsrcRVA        = 0x1000
		rsrcRawOff     = 0x200
	)
	optHeaderSize := 240 // PE32+
	if is32 {
		optHeaderSize = 224 // PE32
	}

	vsVer := buildVSVersionInfo(info)
	rsrcSection := buildResourceSection(rsrcRVA, vsVer)
	rsrcRawSize := alignUpInt(len(rsrcSection), 0x200)
	rsrcVirtSize := len(rsrcSection)

	var rdataSection []byte
	if len(info.ExtraStrings) > 0 {
		var sb bytes.Buffer
		for _, s := range info.ExtraStrings {
			sb.WriteString(s)
			sb.WriteByte(0)
		}
		rdataSection = sb.Bytes()
	}

	numSections := uint16(1)
	rdataRVA := alignUpInt(rsrcRVA+rsrcVirtSize, 0x1000)
	rdataRawOff := rsrcRawOff + rsrcRawSize
	rdataRawSize := 0
	rdataVirtSize := len(rdataSection)
	sizeOfImage := alignUpInt(rsrcRVA+rsrcVirtSize, 0x1000)
	if rdataVirtSize > 0 {
		numSections = 2
		rdataRawSize = alignUpInt(rdataVirtSize, 0x200)
		sizeOfImage = alignUpInt(rdataRVA+rdataVirtSize, 0x1000)
	}

	ts := uint32(time.Date(2024, 1, 15, 0, 0, 0, 0, time.UTC).Unix())
	if rawTS := strings.TrimSpace(info.Timestamp); rawTS != "" {
		if parsed, err := time.Parse(time.RFC3339, rawTS); err == nil {
			ts = uint32(parsed.Unix())
		} else if unixSec, err := strconv.ParseInt(rawTS, 10, 64); err == nil && unixSec > 0 {
			ts = uint32(unixSec)
		}
	}

	buf := make([]byte, headersRawSize+rsrcRawSize+rdataRawSize)

	// 1. DOS Header ("MZ" + e_lfanew at 0x3C pointing to PE signature at 0x80)
	buf[0] = 'M'
	buf[1] = 'Z'
	binary.LittleEndian.PutUint32(buf[0x3C:0x40], dosHeaderSize)

	// 2. PE Signature ("PE\0\0")
	off := dosHeaderSize
	copy(buf[off:off+4], []byte{'P', 'E', 0x00, 0x00})
	off += peSigSize

	// 3. COFF File Header (20 bytes)
	machine := uint16(0x8664) // IMAGE_FILE_MACHINE_AMD64
	chars := uint16(0x0022)   // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
	if is32 {
		machine = 0x014C // IMAGE_FILE_MACHINE_I386
		chars = 0x0102   // EXECUTABLE_IMAGE | 32BIT_MACHINE
	}
	if info.IsDLL {
		chars |= 0x2000 // IMAGE_FILE_DLL
	}
	binary.LittleEndian.PutUint16(buf[off+0:off+2], machine)
	binary.LittleEndian.PutUint16(buf[off+2:off+4], numSections)
	binary.LittleEndian.PutUint32(buf[off+4:off+8], ts)
	binary.LittleEndian.PutUint16(buf[off+16:off+18], uint16(optHeaderSize))
	binary.LittleEndian.PutUint16(buf[off+18:off+20], chars)
	off += coffHeaderSize

	// 4. Optional Header (PE32 = 224 bytes, PE32+ = 240 bytes)
	opt := buf[off : off+optHeaderSize]
	if is32 {
		binary.LittleEndian.PutUint16(opt[0:2], 0x010B) // PE32 magic
	} else {
		binary.LittleEndian.PutUint16(opt[0:2], 0x020B) // PE32+ magic
	}
	opt[2] = 14                                       // MajorLinkerVersion
	binary.LittleEndian.PutUint32(opt[32:36], 0x1000) // SectionAlignment
	binary.LittleEndian.PutUint32(opt[36:40], 0x200)  // FileAlignment
	binary.LittleEndian.PutUint16(opt[40:42], 10)     // MajorOperatingSystemVersion
	binary.LittleEndian.PutUint16(opt[48:50], 10)     // MajorSubsystemVersion
	binary.LittleEndian.PutUint32(opt[56:60], uint32(sizeOfImage))
	binary.LittleEndian.PutUint32(opt[60:64], headersRawSize)
	binary.LittleEndian.PutUint16(opt[68:70], 3) // IMAGE_SUBSYSTEM_WINDOWS_CUI
	if is32 {
		binary.LittleEndian.PutUint32(opt[92:96], 16) // NumberOfRvaAndSizes = 16
		// DataDirectory[2] = Resource Table (offset 96 + 2*8 = 112)
		binary.LittleEndian.PutUint32(opt[112:116], rsrcRVA)
		binary.LittleEndian.PutUint32(opt[116:120], uint32(rsrcVirtSize))
	} else {
		binary.LittleEndian.PutUint32(opt[108:112], 16) // NumberOfRvaAndSizes = 16
		// DataDirectory[2] = Resource Table (offset 112 + 2*8 = 128)
		binary.LittleEndian.PutUint32(opt[128:132], rsrcRVA)
		binary.LittleEndian.PutUint32(opt[132:136], uint32(rsrcVirtSize))
	}
	off += optHeaderSize

	// 5. Section Header 0: ".rsrc" (40 bytes)
	sec := buf[off : off+secHeaderSize]
	copy(sec[0:8], []byte(".rsrc\x00\x00\x00"))
	binary.LittleEndian.PutUint32(sec[8:12], uint32(rsrcVirtSize))
	binary.LittleEndian.PutUint32(sec[12:16], rsrcRVA)
	binary.LittleEndian.PutUint32(sec[16:20], uint32(rsrcRawSize))
	binary.LittleEndian.PutUint32(sec[20:24], rsrcRawOff)
	binary.LittleEndian.PutUint32(sec[36:40], 0x40000040) // IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ
	off += secHeaderSize

	// 5b. Optional Section Header 1: ".rdata" (40 bytes)
	if rdataVirtSize > 0 {
		sec2 := buf[off : off+secHeaderSize]
		copy(sec2[0:8], []byte(".rdata\x00\x00"))
		binary.LittleEndian.PutUint32(sec2[8:12], uint32(rdataVirtSize))
		binary.LittleEndian.PutUint32(sec2[12:16], uint32(rdataRVA))
		binary.LittleEndian.PutUint32(sec2[16:20], uint32(rdataRawSize))
		binary.LittleEndian.PutUint32(sec2[20:24], uint32(rdataRawOff))
		binary.LittleEndian.PutUint32(sec2[36:40], 0x40000040)
	}

	// 6. Copy section payloads
	copy(buf[rsrcRawOff:], rsrcSection)
	if rdataVirtSize > 0 {
		copy(buf[rdataRawOff:], rdataSection)
	}
	return buf
}

// buildResourceSection constructs a 3-level Win32 resource directory tree:
// Type=16 (RT_VERSION) -> ID=1 -> Lang=0x0409 -> IMAGE_RESOURCE_DATA_ENTRY -> vsVersionBytes.
func buildResourceSection(baseRVA uint32, vsVersionBytes []byte) []byte {
	// Each directory level: 16-byte IMAGE_RESOURCE_DIRECTORY + 1 * 8-byte IMAGE_RESOURCE_DIRECTORY_ENTRY = 24 bytes.
	// 3 levels = 72 bytes; IMAGE_RESOURCE_DATA_ENTRY = 16 bytes; total tree header = 88 bytes.
	const (
		dir1Off   = 0
		dir2Off   = 24
		dir3Off   = 48
		dataEntry = 72
		payloadOff = 88
	)

	out := make([]byte, payloadOff+len(vsVersionBytes))

	// Level 1: Type = 16 (RT_VERSION) -> subdirectory at dir2Off
	binary.LittleEndian.PutUint16(out[dir1Off+14:dir1Off+16], 1) // NumberOfIdEntries = 1
	binary.LittleEndian.PutUint32(out[dir1Off+16:dir1Off+20], 16)
	binary.LittleEndian.PutUint32(out[dir1Off+20:dir1Off+24], 0x80000000|dir2Off)

	// Level 2: Name/ID = 1 -> subdirectory at dir3Off
	binary.LittleEndian.PutUint16(out[dir2Off+14:dir2Off+16], 1)
	binary.LittleEndian.PutUint32(out[dir2Off+16:dir2Off+20], 1)
	binary.LittleEndian.PutUint32(out[dir2Off+20:dir2Off+24], 0x80000000|dir3Off)

	// Level 3: Language = 0x0409 (en-US) -> data entry at dataEntry
	binary.LittleEndian.PutUint16(out[dir3Off+14:dir3Off+16], 1)
	binary.LittleEndian.PutUint32(out[dir3Off+16:dir3Off+20], 0x0409)
	binary.LittleEndian.PutUint32(out[dir3Off+20:dir3Off+24], dataEntry)

	// IMAGE_RESOURCE_DATA_ENTRY
	binary.LittleEndian.PutUint32(out[dataEntry+0:dataEntry+4], baseRVA+payloadOff)
	binary.LittleEndian.PutUint32(out[dataEntry+4:dataEntry+8], uint32(len(vsVersionBytes)))
	binary.LittleEndian.PutUint32(out[dataEntry+8:dataEntry+12], 0) // CodePage
	binary.LittleEndian.PutUint32(out[dataEntry+12:dataEntry+16], 0)

	copy(out[payloadOff:], vsVersionBytes)
	return out
}

// buildVSVersionInfo encodes a standard Win32 VS_VERSIONINFO structure.
func buildVSVersionInfo(info PEVersionInfo) []byte {
	fMaj, fMin, fBuild, fRev := parseFourPartVersion(info.FileVersion)
	pMaj, pMin, pBuild, pRev := parseFourPartVersion(info.ProductVersion)

	// VS_FIXEDFILEINFO (52 bytes)
	fixed := make([]byte, 52)
	binary.LittleEndian.PutUint32(fixed[0:4], 0xFEEF04BD)  // dwSignature
	binary.LittleEndian.PutUint32(fixed[4:8], 0x00010000)  // dwStrucVersion
	binary.LittleEndian.PutUint32(fixed[8:12], uint32(fMaj)<<16|uint32(fMin))
	binary.LittleEndian.PutUint32(fixed[12:16], uint32(fBuild)<<16|uint32(fRev))
	binary.LittleEndian.PutUint32(fixed[16:20], uint32(pMaj)<<16|uint32(pMin))
	binary.LittleEndian.PutUint32(fixed[20:24], uint32(pBuild)<<16|uint32(pRev))
	binary.LittleEndian.PutUint32(fixed[24:28], 0x0000003F) // dwFileFlagsMask
	binary.LittleEndian.PutUint32(fixed[28:32], 0x00000000) // dwFileFlags
	binary.LittleEndian.PutUint32(fixed[32:36], 0x00040004) // VOS_NT_WINDOWS32
	if info.IsDLL {
		binary.LittleEndian.PutUint32(fixed[36:40], 0x00000002) // VFT_DLL
	} else {
		binary.LittleEndian.PutUint32(fixed[36:40], 0x00000001) // VFT_APP
	}

	// Build StringTable "040904B0" (US English, Unicode)
	pairs := [][2]string{
		{"Comments", info.Comments},
		{"CompanyName", info.CompanyName},
		{"FileDescription", info.FileDescription},
		{"FileVersion", info.FileVersion},
		{"InternalName", info.InternalName},
		{"LegalCopyright", info.LegalCopyright},
		{"LegalTrademarks", info.LegalTrademarks},
		{"OriginalFilename", info.OriginalFilename},
		{"PrivateBuild", info.PrivateBuild},
		{"ProductName", info.ProductName},
		{"ProductVersion", info.ProductVersion},
		{"SpecialBuild", info.SpecialBuild},
	}
	var stringEntries []byte
	for _, kv := range pairs {
		if kv[1] == "" {
			continue
		}
		stringEntries = pad4(stringEntries)
		stringEntries = append(stringEntries, encodeVersionString(kv[0], kv[1])...)
	}

	stringTable := encodeVersionNode("040904B0", 1, nil, stringEntries)
	stringFileInfo := encodeVersionNode("StringFileInfo", 1, nil, stringTable)

	// VarFileInfo -> Translation = 0x0409, 0x04B0
	transVal := []byte{0x09, 0x04, 0xB0, 0x04}
	varEntry := encodeVersionNode("Translation", 0, transVal, nil)
	varFileInfo := encodeVersionNode("VarFileInfo", 1, nil, varEntry)

	var children []byte
	children = append(children, stringFileInfo...)
	children = pad4(children)
	children = append(children, varFileInfo...)

	return encodeVersionNode("VS_VERSION_INFO", 0, fixed, children)
}

func encodeVersionString(key, value string) []byte {
	valBytes := encodeUTF16LENull(value)
	valWords := uint16(len(valBytes) / 2)
	keyBytes := encodeUTF16LENull(key)

	var b []byte
	b = append(b, 0, 0) // wLength placeholder
	b = binary.LittleEndian.AppendUint16(b, valWords)
	b = binary.LittleEndian.AppendUint16(b, 1) // wType = 1 (text)
	b = append(b, keyBytes...)
	b = pad4(b)
	b = append(b, valBytes...)
	binary.LittleEndian.PutUint16(b[0:2], uint16(len(b)))
	return b
}

func encodeVersionNode(key string, wType uint16, value []byte, children []byte) []byte {
	keyBytes := encodeUTF16LENull(key)
	var b []byte
	b = append(b, 0, 0) // wLength placeholder
	b = binary.LittleEndian.AppendUint16(b, uint16(len(value)))
	b = binary.LittleEndian.AppendUint16(b, wType)
	b = append(b, keyBytes...)
	if len(value) > 0 {
		b = pad4(b)
		b = append(b, value...)
	}
	if len(children) > 0 {
		b = pad4(b)
		b = append(b, children...)
	}
	binary.LittleEndian.PutUint16(b[0:2], uint16(len(b)))
	return b
}

// GenerateJARStub produces a valid ZIP/JAR file containing Maven/Manifest metadata and,
// when requested, a minimal Java class stub for org/apache/logging/log4j/core/lookup/JndiLookup.class.
func GenerateJARStub(meta JARArtifact) []byte {
	if meta.Version == "" {
		meta.Version = "2.14.1"
	}
	if meta.GroupID == "" {
		meta.GroupID = "org.apache.logging.log4j"
	}
	if meta.ArtifactID == "" {
		meta.ArtifactID = "log4j-core"
	}
	if meta.Title == "" {
		meta.Title = "Apache Log4j Core"
	}
	if meta.Vendor == "" {
		meta.Vendor = "The Apache Software Foundation"
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	writeEntry := func(name, content string) {
		hdr := &zip.FileHeader{
			Name:     name,
			Method:   zip.Deflate,
			Modified: time.Date(2023, 6, 1, 0, 0, 0, 0, time.UTC),
		}
		if w, err := zw.CreateHeader(hdr); err == nil {
			_, _ = w.Write([]byte(content))
		}
	}

	manifest := fmt.Sprintf("Manifest-Version: 1.0\r\nImplementation-Title: %s\r\nImplementation-Version: %s\r\nImplementation-Vendor: %s\r\n",
		meta.Title, meta.Version, meta.Vendor)
	writeEntry("META-INF/MANIFEST.MF", manifest)

	pomProps := fmt.Sprintf("#Generated by Simverse\nversion=%s\ngroupId=%s\nartifactId=%s\n",
		meta.Version, meta.GroupID, meta.ArtifactID)
	writeEntry(fmt.Sprintf("META-INF/maven/%s/%s/pom.properties", meta.GroupID, meta.ArtifactID), pomProps)

	if meta.IncludeJndiLookup {
		// Minimal Java class header (0xCAFEBABE, Java 8 major=52) + class name marker.
		classStub := append([]byte{0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x34}, []byte("org/apache/logging/log4j/core/lookup/JndiLookup")...)
		hdr := &zip.FileHeader{
			Name:     "org/apache/logging/log4j/core/lookup/JndiLookup.class",
			Method:   zip.Deflate,
			Modified: time.Date(2023, 6, 1, 0, 0, 0, 0, time.UTC),
		}
		if w, err := zw.CreateHeader(hdr); err == nil {
			_, _ = w.Write(classStub)
		}
	}

	_ = zw.Close()
	return buf.Bytes()
}

// GenerateArchiveStub builds a valid ZIP-compatible archive (.zip, .jar, .war, .ear, .whl, .egg, .vsix, .xpi)
// from declarative text entries, base64 entries, and recursive nested archives.
func GenerateArchiveStub(arc ArchiveArtifact) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	modTime := time.Date(2024, 1, 15, 0, 0, 0, 0, time.UTC)

	writeBytes := func(name string, data []byte) {
		hdr := &zip.FileHeader{
			Name:     strings.TrimPrefix(strings.ReplaceAll(name, `\`, "/"), "/"),
			Method:   zip.Deflate,
			Modified: modTime,
		}
		if w, err := zw.CreateHeader(hdr); err == nil {
			_, _ = w.Write(data)
		}
	}

	if len(arc.Entries) > 0 {
		keys := make([]string, 0, len(arc.Entries))
		for k := range arc.Entries {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			writeBytes(k, []byte(arc.Entries[k]))
		}
	}

	if len(arc.EntriesBase64) > 0 {
		keys := make([]string, 0, len(arc.EntriesBase64))
		for k := range arc.EntriesBase64 {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if raw, err := base64.StdEncoding.DecodeString(arc.EntriesBase64[k]); err == nil {
				writeBytes(k, raw)
			}
		}
	}

	if len(arc.NestedArchives) > 0 {
		keys := make([]string, 0, len(arc.NestedArchives))
		for k := range arc.NestedArchives {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if child := arc.NestedArchives[k]; child != nil {
				writeBytes(k, GenerateArchiveStub(*child))
			}
		}
	}

	_ = zw.Close()
	return buf.Bytes()
}

func parseFourPartVersion(v string) (uint16, uint16, uint16, uint16) {
	v = strings.TrimSpace(v)
	// Strip any trailing text after space (e.g., "10.0.19045.3636 (WinBuild...)")
	if idx := strings.IndexByte(v, ' '); idx >= 0 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	var nums [4]uint16
	for i := 0; i < 4 && i < len(parts); i++ {
		n, _ := strconv.Atoi(strings.TrimSpace(parts[i]))
		if n < 0 {
			n = 0
		}
		if n > 0xFFFF {
			n = 0xFFFF
		}
		nums[i] = uint16(n)
	}
	return nums[0], nums[1], nums[2], nums[3]
}

func encodeUTF16LENull(s string) []byte {
	out := make([]byte, (len([]rune(s))+1)*2)
	i := 0
	for _, r := range s {
		binary.LittleEndian.PutUint16(out[i:i+2], uint16(r))
		i += 2
	}
	return out
}

func pad4(b []byte) []byte {
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func alignUpInt(n, align int) int {
	if align <= 0 {
		return n
	}
	return (n + align - 1) &^ (align - 1)
}
