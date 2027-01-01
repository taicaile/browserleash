//go:build ignore

// generate_icon.go generates the 1024x1024 Direction B ("Leash Hound" — Minimalist
// Geometric Guard Dog with Emerald Leash Collar) BrowserLeash app icon at
// desktop/build/appicon.png, multi-size Windows icon.ico, Windows COFF .syso
// resource objects, and macOS menu bar monochrome template PNGs using only the
// Go standard library.
//
// Run from desktop/:
//   go run ./scripts/generate_icon.go
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	size       = 1024
	subSamples = 4 // 4x4 supersampling for crisp edges at 1024px, 128px, and 32px
)

func main() {
	sysoOnly := flag.Bool("syso-only", false, "regenerate Windows .syso files from existing build/windows/icon.ico and info.json without re-rasterizing PNGs")
	infoJSONFlag := flag.String("info-json", filepath.Join("build", "windows", "info.json"), "path to Windows info.json")
	icoFlag := flag.String("ico", filepath.Join("build", "windows", "icon.ico"), "path to multi-size Windows icon.ico")
	outDirFlag := flag.String("out-dir", ".", "output directory for rsrc_windows_{amd64,arm64}.syso")
	flag.Parse()

	icoSizes := []int{16, 24, 32, 48, 64, 128, 256}
	var frames [][]byte

	if *sysoOnly {
		var err error
		icoSizes, frames, err = readFramesFromICO(*icoFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read %s: %v\n", *icoFlag, err)
			os.Exit(1)
		}
	} else {
		outPath := filepath.Join("build", "appicon.png")
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "mkdir: %v\n", err)
			os.Exit(1)
		}

		img := renderIcon(size)
		f, err := os.Create(outPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "create %s: %v\n", outPath, err)
			os.Exit(1)
		}
		if err := png.Encode(f, img); err != nil {
			f.Close()
			fmt.Fprintf(os.Stderr, "encode png: %v\n", err)
			os.Exit(1)
		}
		f.Close()
		fmt.Printf("Generated %s (%dx%d)\n", outPath, size, size)

		icoBytes, builtFrames, err := buildMultiSizeICO(icoSizes)
		if err != nil {
			fmt.Fprintf(os.Stderr, "build %s: %v\n", *icoFlag, err)
			os.Exit(1)
		}
		if err := os.MkdirAll(filepath.Dir(*icoFlag), 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "mkdir %s: %v\n", *icoFlag, err)
			os.Exit(1)
		}
		if err := os.WriteFile(*icoFlag, icoBytes, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write %s: %v\n", *icoFlag, err)
			os.Exit(1)
		}
		frames = builtFrames
		fmt.Printf("Generated %s (16..256 multi-size ICO)\n", *icoFlag)

		// Also generate monochrome macOS menu bar template PNGs (18x18 @1x, 36x36 @2x)
		// matching the 16px in-app titlebar Leash Hound silhouette.
		for _, tmpl := range []struct {
			path string
			dim  int
		}{
			{path: filepath.Join("build", "tray-template-1x.png"), dim: 18},
			{path: filepath.Join("build", "tray-template.png"), dim: 36},
		} {
			tImg := renderTrayTemplateIcon(tmpl.dim)
			tf, err := os.Create(tmpl.path)
			if err != nil {
				fmt.Fprintf(os.Stderr, "create %s: %v\n", tmpl.path, err)
				os.Exit(1)
			}
			if err := png.Encode(tf, tImg); err != nil {
				tf.Close()
				fmt.Fprintf(os.Stderr, "encode %s: %v\n", tmpl.path, err)
				os.Exit(1)
			}
			tf.Close()
			fmt.Printf("Generated %s (%dx%d monochrome template)\n", tmpl.path, tmpl.dim, tmpl.dim)
		}
	}

	versionBytes, fileVerFull, err := buildWindowsVersionInfoFromJSON(*infoJSONFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "build RT_VERSION: %v\n", err)
		os.Exit(1)
	}
	if err := os.MkdirAll(*outDirFlag, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir %s: %v\n", *outDirFlag, err)
		os.Exit(1)
	}

	for _, target := range []struct {
		name      string
		machine   uint16
		relocType uint16
	}{
		{name: "rsrc_windows_amd64.syso", machine: 0x8664, relocType: 0x0003},
		{name: "rsrc_windows_arm64.syso", machine: 0xAA64, relocType: 0x0002},
	} {
		outPath := filepath.Join(*outDirFlag, target.name)
		sysoBytes, err := buildWindowsResourceSYSO(icoSizes, frames, versionBytes, fileVerFull, target.machine, target.relocType)
		if err != nil {
			fmt.Fprintf(os.Stderr, "build %s: %v\n", outPath, err)
			os.Exit(1)
		}
		if err := os.WriteFile(outPath, sysoBytes, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write %s: %v\n", outPath, err)
			os.Exit(1)
		}
		fmt.Printf("Generated %s (%d bytes, machine=0x%04x, with RT_VERSION)\n", outPath, len(sysoBytes), target.machine)
	}
}

func readFramesFromICO(path string) ([]int, [][]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	if len(raw) < 6 {
		return nil, nil, fmt.Errorf("ICO too short: %d bytes", len(raw))
	}
	if binary.LittleEndian.Uint16(raw[0:2]) != 0 || binary.LittleEndian.Uint16(raw[2:4]) != 1 {
		return nil, nil, fmt.Errorf("invalid ICO header")
	}
	count := int(binary.LittleEndian.Uint16(raw[4:6]))
	if count <= 0 || len(raw) < 6+count*16 {
		return nil, nil, fmt.Errorf("invalid ICO directory count=%d", count)
	}
	sizes := make([]int, 0, count)
	frames := make([][]byte, 0, count)
	for i := 0; i < count; i++ {
		off := 6 + i*16
		w := int(raw[off])
		if w == 0 {
			w = 256
		}
		sz := int(binary.LittleEndian.Uint32(raw[off+8 : off+12]))
		imgOff := int(binary.LittleEndian.Uint32(raw[off+12 : off+16]))
		if imgOff < 6+count*16 || imgOff+sz > len(raw) {
			return nil, nil, fmt.Errorf("ICO frame %d out of bounds", i)
		}
		sizes = append(sizes, w)
		frames = append(frames, raw[imgOff:imgOff+sz])
	}
	return sizes, frames, nil
}

func buildMultiSizeICO(sizes []int) ([]byte, [][]byte, error) {
	frames := make([][]byte, 0, len(sizes))
	for _, s := range sizes {
		im := renderIcon(s)
		var buf bytes.Buffer
		if err := png.Encode(&buf, im); err != nil {
			return nil, nil, err
		}
		frames = append(frames, buf.Bytes())
	}

	var out bytes.Buffer
	// ICONDIR header: reserved=0, type=1 (ICO), count=len(sizes)
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(sizes)))

	offset := uint32(6 + 16*len(sizes))
	for i, s := range sizes {
		w := uint8(s)
		h := uint8(s)
		if s >= 256 {
			w = 0
			h = 0
		}
		// ICONDIRENTRY (16 bytes)
		out.WriteByte(w)
		out.WriteByte(h)
		out.WriteByte(0) // color count
		out.WriteByte(0) // reserved
		_ = binary.Write(&out, binary.LittleEndian, uint16(1))             // planes
		_ = binary.Write(&out, binary.LittleEndian, uint16(32))            // bit count
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(frames[i]))) // bytes in res
		_ = binary.Write(&out, binary.LittleEndian, offset)                // image offset
		offset += uint32(len(frames[i]))
	}
	for _, frame := range frames {
		out.Write(frame)
	}
	return out.Bytes(), frames, nil
}

func buildWindowsAppManifestXML(fileVerFull string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly manifestVersion="1.0" xmlns="urn:schemas-microsoft-com:asm.v1" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">
  <assemblyIdentity type="win32" name="io.github.taicaile.browserleash" version="%s" processorArchitecture="*"/>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <asmv3:application>
    <asmv3:windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">permonitorv2,permonitor</dpiAwareness>
    </asmv3:windowsSettings>
  </asmv3:application>
</assembly>
`, fileVerFull)
}

type rsrcLeaf struct {
	typeID uint32
	nameID uint32
	langID uint32
	data   []byte
}

type winInfoJSON struct {
	Fixed struct {
		FileVersion string `json:"file_version"`
	} `json:"fixed"`
	Info map[string]struct {
		ProductVersion  string `json:"ProductVersion"`
		CompanyName     string `json:"CompanyName"`
		FileDescription string `json:"FileDescription"`
		LegalCopyright  string `json:"LegalCopyright"`
		ProductName     string `json:"ProductName"`
		Comments        string `json:"Comments"`
	} `json:"info"`
}

func parseVersionQuad(ver string) [4]uint16 {
	var out [4]uint16
	cleaned := strings.TrimPrefix(strings.TrimSpace(ver), "v")
	if idx := strings.IndexAny(cleaned, "-+"); idx >= 0 {
		cleaned = cleaned[:idx]
	}
	parts := strings.Split(cleaned, ".")
	for i := 0; i < len(parts) && i < 4; i++ {
		if n, err := strconv.Atoi(strings.TrimSpace(parts[i])); err == nil && n >= 0 && n <= 65535 {
			out[i] = uint16(n)
		}
	}
	return out
}

func utf16NullTerminated(s string) []byte {
	u := utf16.Encode([]rune(s))
	u = append(u, 0)
	var b bytes.Buffer
	for _, ch := range u {
		_ = binary.Write(&b, binary.LittleEndian, ch)
	}
	return b.Bytes()
}

func padAlign4(buf *bytes.Buffer) {
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
}

func buildVersionBlock(key string, wType uint16, wValueLength uint16, value []byte, children [][]byte) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, uint16(0)) // wLength placeholder
	_ = binary.Write(&b, binary.LittleEndian, wValueLength)
	_ = binary.Write(&b, binary.LittleEndian, wType)
	b.Write(utf16NullTerminated(key))
	padAlign4(&b)
	if len(value) > 0 {
		b.Write(value)
	}
	for _, child := range children {
		padAlign4(&b)
		b.Write(child)
	}
	raw := b.Bytes()
	binary.LittleEndian.PutUint16(raw[0:2], uint16(len(raw)))
	return raw
}

func buildVersionStringEntry(key, val string) []byte {
	valBytes := utf16NullTerminated(val)
	// For wType=1 (text), wValueLength is the length in UTF-16 code units (including NUL).
	return buildVersionBlock(key, 1, uint16(len(valBytes)/2), valBytes, nil)
}

// buildWindowsVersionInfoFromJSON builds a standard Win32 RT_VERSION (VS_VERSIONINFO) binary
// block from desktop/build/windows/info.json so PowerShell (Get-Item BrowserLeash.exe).VersionInfo
// and Windows File Properties read accurate ProductVersion / FileVersion metadata.
func buildWindowsVersionInfoFromJSON(infoPath string) ([]byte, string, error) {
	raw, err := os.ReadFile(infoPath)
	if err != nil {
		return nil, "", fmt.Errorf("read %s: %w", infoPath, err)
	}
	var cfg winInfoJSON
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, "", fmt.Errorf("parse %s: %w", infoPath, err)
	}
	meta := cfg.Info["0000"]
	prodVer := strings.TrimSpace(meta.ProductVersion)
	if prodVer == "" {
		prodVer = strings.TrimSpace(cfg.Fixed.FileVersion)
	}
	if prodVer == "" {
		prodVer = "0.2.0"
	}
	fileVer := strings.TrimSpace(cfg.Fixed.FileVersion)
	if fileVer == "" {
		fileVer = prodVer
	}
	fq := parseVersionQuad(fileVer)
	pq := parseVersionQuad(prodVer)
	fileVerFull := fmt.Sprintf("%d.%d.%d.%d", fq[0], fq[1], fq[2], fq[3])

	// VS_FIXEDFILEINFO (52 bytes)
	var fixed bytes.Buffer
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0xFEEF04BD))                      // dwSignature
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0x00010000))                      // dwStrucVersion
	_ = binary.Write(&fixed, binary.LittleEndian, (uint32(fq[0])<<16)|uint32(fq[1]))       // dwFileVersionMS
	_ = binary.Write(&fixed, binary.LittleEndian, (uint32(fq[2])<<16)|uint32(fq[3]))       // dwFileVersionLS
	_ = binary.Write(&fixed, binary.LittleEndian, (uint32(pq[0])<<16)|uint32(pq[1]))       // dwProductVersionMS
	_ = binary.Write(&fixed, binary.LittleEndian, (uint32(pq[2])<<16)|uint32(pq[3]))       // dwProductVersionLS
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0x0000003F))                      // dwFileFlagsMask
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0))                               // dwFileFlags
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0x00040004))                      // dwFileOS (VOS_NT_WINDOWS32)
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0x00000001))                      // dwFileType (VFT_APP)
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0))                               // dwFileSubtype
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0))                               // dwFileDateMS
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0))                               // dwFileDateLS

	kv := [][2]string{
		{"Comments", meta.Comments},
		{"CompanyName", meta.CompanyName},
		{"FileDescription", meta.FileDescription},
		{"FileVersion", fileVerFull},
		{"InternalName", "BrowserLeash.exe"},
		{"LegalCopyright", meta.LegalCopyright},
		{"OriginalFilename", "BrowserLeash.exe"},
		{"ProductName", meta.ProductName},
		{"ProductVersion", prodVer},
	}
	strEntries := make([][]byte, 0, len(kv))
	for _, pair := range kv {
		if strings.TrimSpace(pair[1]) == "" {
			continue
		}
		strEntries = append(strEntries, buildVersionStringEntry(pair[0], pair[1]))
	}
	// 040904B0 = US English (0x0409) + Unicode UTF-16LE (0x04B0)
	strTable := buildVersionBlock("040904B0", 1, 0, nil, strEntries)
	strFileInfo := buildVersionBlock("StringFileInfo", 1, 0, nil, [][]byte{strTable})

	var trans bytes.Buffer
	_ = binary.Write(&trans, binary.LittleEndian, uint16(0x0409))
	_ = binary.Write(&trans, binary.LittleEndian, uint16(0x04B0))
	varEntry := buildVersionBlock("Translation", 0, uint16(trans.Len()), trans.Bytes(), nil)
	varFileInfo := buildVersionBlock("VarFileInfo", 1, 0, nil, [][]byte{varEntry})

	return buildVersionBlock(
		"VS_VERSION_INFO",
		0,
		uint16(fixed.Len()),
		fixed.Bytes(),
		[][]byte{strFileInfo, varFileInfo},
	), fileVerFull, nil
}

// buildWindowsResourceSYSO creates a standard Windows COFF .syso object file containing a
// single .rsrc section with RT_ICON (3) IDs 1..N, RT_GROUP_ICON (14) ID 3 (Wails AppIconID),
// RT_VERSION (16) ID 1 (VS_VERSIONINFO), and RT_MANIFEST (24) ID 1 (PerMonitorV2 DPI awareness).
// Both standalone `go build` and `wails build -s -nopackage` automatically embed this .rsrc section.
func buildWindowsResourceSYSO(sizes []int, frames [][]byte, versionInfo []byte, fileVerFull string, machine, relocType uint16) ([]byte, error) {
	if len(sizes) == 0 || len(sizes) != len(frames) {
		return nil, fmt.Errorf("invalid icon frames: sizes=%d frames=%d", len(sizes), len(frames))
	}
	if len(versionInfo) == 0 {
		return nil, fmt.Errorf("empty RT_VERSION payload")
	}

	// Build GRPICONDIR for RT_GROUP_ICON (ID 3 = winc.AppIconID).
	var grp bytes.Buffer
	_ = binary.Write(&grp, binary.LittleEndian, uint16(0))           // idReserved
	_ = binary.Write(&grp, binary.LittleEndian, uint16(1))           // idType (1 = icon)
	_ = binary.Write(&grp, binary.LittleEndian, uint16(len(frames))) // idCount
	for i, s := range sizes {
		w := uint8(s)
		h := uint8(s)
		if s >= 256 {
			w = 0
			h = 0
		}
		grp.WriteByte(w)
		grp.WriteByte(h)
		grp.WriteByte(0) // bColorCount
		grp.WriteByte(0) // bReserved
		_ = binary.Write(&grp, binary.LittleEndian, uint16(1))              // wPlanes
		_ = binary.Write(&grp, binary.LittleEndian, uint16(32))             // wBitCount
		_ = binary.Write(&grp, binary.LittleEndian, uint32(len(frames[i]))) // dwBytesInRes
		_ = binary.Write(&grp, binary.LittleEndian, uint16(i+1))            // nID -> RT_ICON ID
	}

	// Resource types MUST be sorted in ascending ID order per PE/COFF spec:
	// 3 (RT_ICON) < 14 (RT_GROUP_ICON) < 16 (RT_VERSION) < 24 (RT_MANIFEST)
	const langENUS = 0x0409
	type typeGroup struct {
		typeID uint32
		leaves []rsrcLeaf
	}
	iconLeaves := make([]rsrcLeaf, 0, len(frames))
	for i, f := range frames {
		iconLeaves = append(iconLeaves, rsrcLeaf{
			typeID: 3,
			nameID: uint32(i + 1),
			langID: langENUS,
			data:   f,
		})
	}
	groups := []typeGroup{
		{typeID: 3, leaves: iconLeaves},
		{typeID: 14, leaves: []rsrcLeaf{{typeID: 14, nameID: 3, langID: langENUS, data: grp.Bytes()}}},
		{typeID: 16, leaves: []rsrcLeaf{{typeID: 16, nameID: 1, langID: langENUS, data: versionInfo}}},
		{typeID: 24, leaves: []rsrcLeaf{{typeID: 24, nameID: 1, langID: langENUS, data: []byte(buildWindowsAppManifestXML(fileVerFull))}}},
	}

	// Compute deterministic offsets inside the .rsrc section:
	// 1. Root IMAGE_RESOURCE_DIRECTORY (16 + 8*len(groups))
	// 2. Level-2 (Name) directories, one per typeGroup (16 + 8*len(leaves))
	// 3. Level-3 (Language) directories, one per leaf (16 + 8*1)
	// 4. IMAGE_RESOURCE_DATA_ENTRY records, one per leaf (16 bytes each)
	// 5. Raw resource payload blobs, 4-byte aligned
	align4 := func(n uint32) uint32 { return (n + 3) &^ 3 }

	totalLeaves := 0
	for _, g := range groups {
		totalLeaves += len(g.leaves)
	}

	rootSize := uint32(16 + 8*len(groups))
	lvl2Offsets := make([]uint32, len(groups))
	cursor := rootSize
	for i, g := range groups {
		lvl2Offsets[i] = cursor
		cursor += uint32(16 + 8*len(g.leaves))
	}

	lvl3Offsets := make([]uint32, totalLeaves)
	for i := 0; i < totalLeaves; i++ {
		lvl3Offsets[i] = cursor
		cursor += 24 // 16-byte header + 1 * 8-byte entry
	}

	dataEntryOffsets := make([]uint32, totalLeaves)
	for i := 0; i < totalLeaves; i++ {
		dataEntryOffsets[i] = cursor
		cursor += 16
	}

	dataPayloadOffsets := make([]uint32, totalLeaves)
	leafIdx := 0
	for _, g := range groups {
		for _, leaf := range g.leaves {
			cursor = align4(cursor)
			dataPayloadOffsets[leafIdx] = cursor
			cursor += uint32(len(leaf.data))
			leafIdx++
		}
	}
	rsrcSize := align4(cursor)

	var rsrc bytes.Buffer
	writeDirHeader := func(idCount uint16) {
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // Characteristics
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // TimeDateStamp
		_ = binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // MajorVersion
		_ = binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // MinorVersion
		_ = binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // NumberOfNamedEntries
		_ = binary.Write(&rsrc, binary.LittleEndian, idCount)   // NumberOfIdEntries
	}
	writeDirEntry := func(id uint32, offset uint32, isSubdir bool) {
		_ = binary.Write(&rsrc, binary.LittleEndian, id)
		if isSubdir {
			offset |= 0x80000000
		}
		_ = binary.Write(&rsrc, binary.LittleEndian, offset)
	}

	// 1. Root directory (Types)
	writeDirHeader(uint16(len(groups)))
	for i, g := range groups {
		writeDirEntry(g.typeID, lvl2Offsets[i], true)
	}

	// 2. Level-2 directories (Names/IDs)
	leafIdx = 0
	for _, g := range groups {
		writeDirHeader(uint16(len(g.leaves)))
		for _, leaf := range g.leaves {
			writeDirEntry(leaf.nameID, lvl3Offsets[leafIdx], true)
			leafIdx++
		}
	}

	// 3. Level-3 directories (Languages)
	leafIdx = 0
	for _, g := range groups {
		for _, leaf := range g.leaves {
			writeDirHeader(1)
			writeDirEntry(leaf.langID, dataEntryOffsets[leafIdx], false)
			leafIdx++
		}
	}

	// 4. IMAGE_RESOURCE_DATA_ENTRY entries + relocation virtual addresses
	relocOffsets := make([]uint32, 0, totalLeaves)
	leafIdx = 0
	for _, g := range groups {
		for _, leaf := range g.leaves {
			relocOffsets = append(relocOffsets, uint32(rsrc.Len()))
			_ = binary.Write(&rsrc, binary.LittleEndian, dataPayloadOffsets[leafIdx]) // OffsetToData (relocated via ADDR32NB)
			_ = binary.Write(&rsrc, binary.LittleEndian, uint32(len(leaf.data)))      // Size
			_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0))                   // CodePage
			_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0))                   // Reserved
			leafIdx++
		}
	}

	// 5. Resource payload data blobs
	leafIdx = 0
	for _, g := range groups {
		for _, leaf := range g.leaves {
			for uint32(rsrc.Len()) < dataPayloadOffsets[leafIdx] {
				rsrc.WriteByte(0)
			}
			rsrc.Write(leaf.data)
			leafIdx++
		}
	}
	for uint32(rsrc.Len()) < rsrcSize {
		rsrc.WriteByte(0)
	}

	// Assemble COFF object file:
	// [0..20)   IMAGE_FILE_HEADER (20 bytes)
	// [20..60)  IMAGE_SECTION_HEADER ".rsrc" (40 bytes)
	// [60..)    .rsrc raw data
	//           Relocation table (10 bytes * len(relocOffsets))
	//           Symbol table (18 bytes * 1 symbol ".rsrc")
	//           String table (4 bytes = uint32(4))
	const (
		coffHeaderSize  = 20
		sectionHdrSize  = 40
		rawDataOffset   = coffHeaderSize + sectionHdrSize
	)
	relocOffset := uint32(rawDataOffset) + rsrcSize
	symtabOffset := relocOffset + uint32(len(relocOffsets)*10)

	var coff bytes.Buffer
	// IMAGE_FILE_HEADER
	_ = binary.Write(&coff, binary.LittleEndian, machine)      // Machine
	_ = binary.Write(&coff, binary.LittleEndian, uint16(1))    // NumberOfSections
	_ = binary.Write(&coff, binary.LittleEndian, uint32(0))    // TimeDateStamp (deterministic)
	_ = binary.Write(&coff, binary.LittleEndian, symtabOffset) // PointerToSymbolTable
	_ = binary.Write(&coff, binary.LittleEndian, uint32(1))    // NumberOfSymbols
	_ = binary.Write(&coff, binary.LittleEndian, uint16(0))    // SizeOfOptionalHeader
	_ = binary.Write(&coff, binary.LittleEndian, uint16(0x0104)) // Characteristics: LINE_NUMS_STRIPPED | 32BIT_MACHINE (standard COFF obj)

	// IMAGE_SECTION_HEADER ".rsrc"
	var secName [8]byte
	copy(secName[:], ".rsrc")
	coff.Write(secName[:])
	_ = binary.Write(&coff, binary.LittleEndian, uint32(0))          // VirtualSize
	_ = binary.Write(&coff, binary.LittleEndian, uint32(0))          // VirtualAddress
	_ = binary.Write(&coff, binary.LittleEndian, rsrcSize)           // SizeOfRawData
	_ = binary.Write(&coff, binary.LittleEndian, uint32(rawDataOffset)) // PointerToRawData
	_ = binary.Write(&coff, binary.LittleEndian, relocOffset)        // PointerToRelocations
	_ = binary.Write(&coff, binary.LittleEndian, uint32(0))          // PointerToLinenumbers
	_ = binary.Write(&coff, binary.LittleEndian, uint16(len(relocOffsets))) // NumberOfRelocations
	_ = binary.Write(&coff, binary.LittleEndian, uint16(0))          // NumberOfLinenumbers
	_ = binary.Write(&coff, binary.LittleEndian, uint32(0x40000040)) // IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ

	// Section raw data
	coff.Write(rsrc.Bytes())

	// Relocations (10 bytes each)
	for _, roff := range relocOffsets {
		_ = binary.Write(&coff, binary.LittleEndian, roff)      // VirtualAddress within .rsrc
		_ = binary.Write(&coff, binary.LittleEndian, uint32(0)) // SymbolTableIndex (0 = ".rsrc")
		_ = binary.Write(&coff, binary.LittleEndian, relocType) // Type (ADDR32NB)
	}

	// Symbol table (18 bytes: ".rsrc", value=0, section=1, type=0, storage=3 STATIC, aux=0)
	coff.Write(secName[:])
	_ = binary.Write(&coff, binary.LittleEndian, uint32(0)) // Value
	_ = binary.Write(&coff, binary.LittleEndian, int16(1))  // SectionNumber (1-based)
	_ = binary.Write(&coff, binary.LittleEndian, uint16(0)) // Type
	coff.WriteByte(3)                                       // StorageClass = IMAGE_SYM_CLASS_STATIC
	coff.WriteByte(0)                                       // NumberOfAuxSymbols

	// String table (empty = 4-byte length field of 4)
	_ = binary.Write(&coff, binary.LittleEndian, uint32(4))

	return coff.Bytes(), nil
}

type rgbaF struct{ r, g, b, a float64 }

func hexRGB(hex uint32, a float64) rgbaF {
	return rgbaF{
		r: float64((hex>>16)&0xFF) / 255.0,
		g: float64((hex>>8)&0xFF) / 255.0,
		b: float64(hex&0xFF) / 255.0,
		a: a,
	}
}

func blendOver(dst, src rgbaF) rgbaF {
	outA := src.a + dst.a*(1-src.a)
	if outA <= 1e-9 {
		return rgbaF{}
	}
	return rgbaF{
		r: (src.r*src.a + dst.r*dst.a*(1-src.a)) / outA,
		g: (src.g*src.a + dst.g*dst.a*(1-src.a)) / outA,
		b: (src.b*src.a + dst.b*dst.a*(1-src.a)) / outA,
		a: outA,
	}
}

func lerp(a, b, t float64) float64 {
	if t < 0 {
		t = 0
	} else if t > 1 {
		t = 1
	}
	return a + (b-a)*t
}

func smoothstep(edge0, edge1, x float64) float64 {
	t := (x - edge0) / (edge1 - edge0)
	if t < 0 {
		t = 0
	} else if t > 1 {
		t = 1
	}
	return t * t * (3 - 2*t)
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func covFromSDF(d, aa float64) float64 {
	return 1.0 - smoothstep(-aa, aa, d)
}

// squircleSDF returns negative inside the superellipse squircle and positive outside.
func squircleSDF(nx, ny, halfSize, power float64) float64 {
	ax := math.Abs(nx) / halfSize
	ay := math.Abs(ny) / halfSize
	v := math.Pow(math.Pow(ax, power)+math.Pow(ay, power), 1.0/power)
	return (v - 1.0) * halfSize
}

func sdCapsule(px, py, ax, ay, bx, by, r float64) float64 {
	pax, pay := px-ax, py-ay
	bax, bay := bx-ax, by-ay
	h := clamp01((pax*bax + pay*bay) / (bax*bax + bay*bay))
	return math.Hypot(pax-bax*h, pay-bay*h) - r
}

type pt2 struct{ x, y float64 }

func cubicPt(p0, p1, p2, p3 pt2, t float64) pt2 {
	u := 1.0 - t
	u2 := u * u
	t2 := t * t
	return pt2{
		x: u2*u*p0.x + 3*u2*t*p1.x + 3*u*t2*p2.x + t2*t*p3.x,
		y: u2*u*p0.y + 3*u2*t*p1.y + 3*u*t2*p2.y + t2*t*p3.y,
	}
}

func sdPolygon(px, py float64, pts []pt2) (signedDist float64, unsignedEdgeDist float64) {
	n := len(pts)
	minDistSq := math.MaxFloat64
	inside := false

	j := n - 1
	for i := 0; i < n; i++ {
		ax, ay := pts[j].x, pts[j].y
		bx, by := pts[i].x, pts[i].y

		if (ay > py) != (by > py) {
			xInt := ax + (py-ay)*(bx-ax)/(by-ay)
			if px < xInt {
				inside = !inside
			}
		}

		ex, ey := bx-ax, by-ay
		wx, wy := px-ax, py-ay
		denom := ex*ex + ey*ey
		t := 0.0
		if denom > 1e-12 {
			t = clamp01((wx*ex + wy*ey) / denom)
		}
		dx := wx - ex*t
		dy := wy - ey*t
		dSq := dx*dx + dy*dy
		if dSq < minDistSq {
			minDistSq = dSq
		}
		j = i
	}

	edgeD := math.Sqrt(minDistSq)
	if inside {
		return -edgeD, edgeD
	}
	return edgeD, edgeD
}

// Canonical 120x120 Direction B ("Leash Hound") symmetric geometric guard-dog silhouette.
// Upright architectural guard-dog ears, structured temples, and a confident tapered hound
// jaw/muzzle seated cleanly into the emerald leash collar (zero round cat cheeks).
var houndHeadPts = buildHoundHeadContour()
var houndMuzzlePts = buildHoundMuzzleContour()
var houndNosePts = buildHoundNoseContour()
var trayHeadPts = buildTrayHeadContour()

func buildHoundHeadContour() []pt2 {
	pts := []pt2{
		// Left temple -> upright geometric guard-dog left ear
		{33.5, 46.5},
		{36.2, 26.5},
	}
	const earSteps = 10
	// Softly rounded architectural left ear apex near (38.0, 22.0)
	for i := 1; i <= earSteps; i++ {
		pts = append(pts, cubicPt(
			pt2{36.2, 26.5}, pt2{36.8, 22.0}, pt2{39.2, 21.6}, pt2{42.0, 24.4},
			float64(i)/float64(earSteps),
		))
	}
	// Left ear inner slope -> level crown -> right ear inner slope
	pts = append(pts,
		pt2{51.2, 34.8},
		pt2{68.8, 34.8},
		pt2{78.0, 24.4},
	)
	// Softly rounded architectural right ear apex near (82.0, 22.0)
	for i := 1; i <= earSteps; i++ {
		pts = append(pts, cubicPt(
			pt2{78.0, 24.4}, pt2{80.8, 21.6}, pt2{83.2, 22.0}, pt2{83.8, 26.5},
			float64(i)/float64(earSteps),
		))
	}
	// Right temple -> structured cheekbone -> angular tapered hound jaw -> neck seated in collar
	pts = append(pts,
		pt2{86.5, 46.5},
		pt2{87.8, 53.2},
	)
	const jawSteps = 14
	for i := 1; i <= jawSteps; i++ {
		pts = append(pts, cubicPt(
			pt2{87.8, 53.2}, pt2{88.2, 58.2}, pt2{84.4, 65.4}, pt2{76.8, 72.6},
			float64(i)/float64(jawSteps),
		))
	}
	// Neck terminates cleanly behind emerald collar pill (y=78.6)
	pts = append(pts,
		pt2{74.2, 75.5},
		pt2{74.2, 80.5},
		pt2{45.8, 80.5},
		pt2{45.8, 75.5},
		pt2{43.2, 72.6},
	)
	// Left angular tapered hound jaw -> cheekbone -> left temple
	for i := 1; i <= jawSteps; i++ {
		pts = append(pts, cubicPt(
			pt2{43.2, 72.6}, pt2{35.6, 65.4}, pt2{31.8, 58.2}, pt2{32.2, 53.2},
			float64(i)/float64(jawSteps),
		))
	}
	return pts
}

func buildHoundMuzzleContour() []pt2 {
	// Restrained architectural snout bridge & muzzle facet (subtle tonal depth, zero cartoon lines)
	return []pt2{
		{56.4, 48.0},
		{63.6, 48.0},
		{69.2, 62.5},
		{66.0, 73.2},
		{54.0, 73.2},
		{50.8, 62.5},
	}
}

func buildHoundNoseContour() []pt2 {
	// Confident geometric guard-dog nose (broad top, crisp downward point)
	return []pt2{
		{54.8, 60.4},
		{65.2, 60.4},
		{64.4, 63.0},
		{60.0, 66.8},
		{55.6, 63.0},
	}
}

func buildTrayHeadContour() []pt2 {
	// Exact 24x24 canonical silhouette matching index.html .brand-hound-svg and tray_darwin.m
	// Upright guard-dog ears + angular tapered hound jaw (sharp at 16x16, <= 3 clean strokes)
	return []pt2{
		{5.4, 9.6},
		{6.3, 3.2},
		{10.1, 6.7},
		{13.9, 6.7},
		{17.7, 3.2},
		{18.6, 9.6},
		{18.9, 11.4},
		{15.8, 15.8},
		{8.2, 15.8},
		{5.1, 11.4},
	}
}

// Direction B ("Leash Hound") palette tokens:
// Refined warm porcelain / light-slate Apple macOS squircle + deep slate geometric hound + emerald #10b981 collar & ring.
var (
	colPorcelainTop = hexRGB(0xFBFBFD, 1.0) // refined warm porcelain highlight
	colPorcelainMid = hexRGB(0xF1F5F9, 1.0) // crisp light-slate midtone
	colPorcelainBot = hexRGB(0xDCE4EE, 1.0) // cool architectural slate base
	colDropShadow   = hexRGB(0x0F172A, 1.0) // clean slate ambient shadow
	colHoundTop     = hexRGB(0x273549, 1.0) // deep slate top highlight
	colHoundBot     = hexRGB(0x0F172A, 1.0) // obsidian slate base
	colMuzzleFacet  = hexRGB(0x334155, 0.55) // subtle geometric snout bridge facet
	colNoseLight    = hexRGB(0xE2E8F0, 1.0) // bright platinum nose top
	colNoseMid      = hexRGB(0x94A3B8, 1.0) // cool slate nose base
	colCollarTop    = hexRGB(0x34D399, 1.0) // emerald highlight
	colCollarMid    = hexRGB(0x10B981, 1.0) // signature emerald #10b981
	colCollarBot    = hexRGB(0x059669, 1.0) // deep emerald bottom
	colRingTop      = hexRGB(0x10B981, 1.0) // leash ring emerald
	colRingBot      = hexRGB(0x047857, 1.0) // deeper emerald ring depth
	colWhite        = hexRGB(0xFFFFFF, 1.0) // crisp eyes & inner rim
)

func samplePixel(px, py, dim float64) rgbaF {
	nx := px/dim - 0.5
	ny := py/dim - 0.5

	const (
		sqHalf  = 0.415 // Apple macOS HIG squircle grid
		sqPower = 4.6
		aaNorm  = 0.0018
	)

	out := rgbaF{}

	// 1. Subtle ambient drop shadow beneath the macOS HIG squircle
	shadowD := squircleSDF(nx, ny-0.014, sqHalf, sqPower)
	if shadowD < 0.050 {
		shAlpha := (1.0 - smoothstep(-0.010, 0.050, shadowD)) * 0.22
		out = blendOver(out, rgbaF{r: colDropShadow.r, g: colDropShadow.g, b: colDropShadow.b, a: shAlpha})
	}

	// 2. Refined Warm Porcelain / Light-Slate Apple macOS Squircle
	dSq := squircleSDF(nx, ny, sqHalf, sqPower)
	if dSq >= aaNorm {
		return out
	}
	cardCov := covFromSDF(dSq, aaNorm)

	// Smooth vertical studio gradient (#fbfbfd -> #f1f5f9 -> #dce4ee)
	gt := clamp01((ny/sqHalf)*0.5 + 0.5)
	var bg rgbaF
	if gt < 0.52 {
		t := gt / 0.52
		bg = rgbaF{
			r: lerp(colPorcelainTop.r, colPorcelainMid.r, t),
			g: lerp(colPorcelainTop.g, colPorcelainMid.g, t),
			b: lerp(colPorcelainTop.b, colPorcelainMid.b, t),
			a: 1.0,
		}
	} else {
		t := (gt - 0.52) / 0.48
		bg = rgbaF{
			r: lerp(colPorcelainMid.r, colPorcelainBot.r, t),
			g: lerp(colPorcelainMid.g, colPorcelainBot.g, t),
			b: lerp(colPorcelainMid.b, colPorcelainBot.b, t),
			a: 1.0,
		}
	}

	// Soft overhead radial studio sheen for subtle depth
	radDist := math.Hypot(nx*0.9, (ny+0.24)*1.15)
	if radDist < 0.55 {
		sheen := (1.0 - smoothstep(0.0, 0.55, radDist)) * 0.34
		bg = blendOver(bg, rgbaF{r: 1.0, g: 1.0, b: 1.0, a: sheen})
	}

	// Crisp Apple HIG inner highlight rim (stronger along top edge, subtle around sides)
	if dSq > -0.022 {
		rimBand := smoothstep(-0.022, -0.005, dSq) * (1.0 - smoothstep(-0.004, 0.0, dSq))
		topBias := lerp(0.88, 0.28, clamp01((ny+sqHalf)/(2*sqHalf)))
		bg = blendOver(bg, rgbaF{r: 1.0, g: 1.0, b: 1.0, a: rimBand * topBias})
	}

	// 3. Map normalized coordinates into canonical 120x120 Leash Hound space
	//    Squircle spans [6..114] (width 108) across [-sqHalf..+sqHalf]
	scale := 108.0 / (2.0 * sqHalf)
	vx := 60.0 + nx*scale
	vy := 60.0 + ny*scale
	aa := aaNorm * scale

	// 3a. Soft contact shadow beneath hound + collar + leash ring on the porcelain tile
	dHeadSh, _ := sdPolygon(vx, vy-2.0, houndHeadPts)
	dCollarSh := sdCapsule(vx, vy-2.2, 44.6, 78.2, 75.4, 78.2, 4.7)
	dRingSh := math.Abs(math.Hypot(vx-60.0, (vy-1.8)-88.0)-6.2) - 1.9
	dGroupSh := math.Min(dHeadSh, math.Min(dCollarSh, dRingSh))
	if dGroupSh < 4.5 {
		shA := (1.0 - smoothstep(-0.8, 4.5, dGroupSh)) * 0.14
		bg = blendOver(bg, rgbaF{r: colDropShadow.r, g: colDropShadow.g, b: colDropShadow.b, a: shA})
	}

	// 3b. Sleek Emerald Leash Ring hanging below collar (rendered behind collar clasp)
	ringR := math.Hypot(vx-60.0, vy-88.0)
	dRing := math.Abs(ringR-6.2) - 1.95
	if dRing < aa {
		rt := clamp01((vy - 80.5) / 15.5)
		ringCol := rgbaF{
			r: lerp(colRingTop.r, colRingBot.r, rt),
			g: lerp(colRingTop.g, colRingBot.g, rt),
			b: lerp(colRingTop.b, colRingBot.b, rt),
			a: covFromSDF(dRing, aa),
		}
		bg = blendOver(bg, ringCol)
	}

	// 3c. Minimalist Geometric Guard Dog Head Silhouette (#273549 -> #0f172a)
	dHead, _ := sdPolygon(vx, vy, houndHeadPts)
	if dHead < aa {
		ht := clamp01((vy - 22.0) / 58.0)
		headCol := rgbaF{
			r: lerp(colHoundTop.r, colHoundBot.r, ht),
			g: lerp(colHoundTop.g, colHoundBot.g, ht),
			b: lerp(colHoundTop.b, colHoundBot.b, ht),
			a: covFromSDF(dHead, aa),
		}
		bg = blendOver(bg, headCol)

		// Subtle architectural snout bridge / muzzle facet clipped cleanly inside head silhouette
		dMuzzlePoly, _ := sdPolygon(vx, vy, houndMuzzlePts)
		dMuzzle := math.Max(dHead, dMuzzlePoly-1.2)
		if dMuzzle < aa {
			bg = blendOver(bg, rgbaF{
				r: colMuzzleFacet.r,
				g: colMuzzleFacet.g,
				b: colMuzzleFacet.b,
				a: colMuzzleFacet.a * covFromSDF(dMuzzle, aa),
			})
		}
	}

	// 3d. Alert Geometric White Eyes (symmetric at x=48.2 and x=71.8, y=49.8, r=3.35)
	dEyeL := math.Hypot(vx-48.2, vy-49.8) - 3.35
	dEyeR := math.Hypot(vx-71.8, vy-49.8) - 3.35
	dEyes := math.Min(dEyeL, dEyeR)
	if dEyes < aa {
		bg = blendOver(bg, rgbaF{r: colWhite.r, g: colWhite.g, b: colWhite.b, a: covFromSDF(dEyes, aa)})
	}

	// 3e. Confident Geometric Guard-Dog Nose (softly rounded r=0.9)
	dNosePoly, _ := sdPolygon(vx, vy, houndNosePts)
	dNose := dNosePoly - 0.9
	if dNose < aa {
		nt := clamp01((vy - 59.5) / 8.0)
		noseCol := rgbaF{
			r: lerp(colNoseLight.r, colNoseMid.r, nt),
			g: lerp(colNoseLight.g, colNoseMid.g, nt),
			b: lerp(colNoseLight.b, colNoseMid.b, nt),
			a: covFromSDF(dNose, aa),
		}
		bg = blendOver(bg, noseCol)
	}

	// 3f. Signature Emerald #10b981 Leash Collar (x=40.5..79.5, y=73.5..82.9, pill r=4.7)
	dCollar := sdCapsule(vx, vy, 45.2, 78.2, 74.8, 78.2, 4.7)
	if dCollar < aa {
		ct := clamp01((vy - 73.5) / 9.4)
		var colCollar rgbaF
		if ct < 0.32 {
			u := ct / 0.32
			colCollar = rgbaF{
				r: lerp(colCollarTop.r, colCollarMid.r, u),
				g: lerp(colCollarTop.g, colCollarMid.g, u),
				b: lerp(colCollarTop.b, colCollarMid.b, u),
				a: 1.0,
			}
		} else {
			u := (ct - 0.32) / 0.68
			colCollar = rgbaF{
				r: lerp(colCollarMid.r, colCollarBot.r, u),
				g: lerp(colCollarMid.g, colCollarBot.g, u),
				b: lerp(colCollarMid.b, colCollarBot.b, u),
				a: 1.0,
			}
		}
		// Subtle top specular highlight on the collar band
		if vy < 76.2 {
			spec := (1.0 - smoothstep(73.5, 76.2, vy)) * 0.24
			colCollar = blendOver(colCollar, rgbaF{r: 1.0, g: 1.0, b: 1.0, a: spec})
		}
		colCollar.a = covFromSDF(dCollar, aa)
		bg = blendOver(bg, colCollar)
	}

	// 4. Crisp subtle outer border ring so porcelain squircle stays sharp on both Light & Dark Docks
	const borderW = 0.0065
	if dSq > -borderW-aaNorm {
		borderCov := smoothstep(-borderW-aaNorm, -borderW+aaNorm, dSq)
		bg = blendOver(bg, rgbaF{r: colDropShadow.r, g: colDropShadow.g, b: colDropShadow.b, a: borderCov * 0.14})
	}

	bg.a = cardCov
	out = blendOver(out, bg)
	return out
}

func sampleTrayTemplatePixel(px, py, dim float64) float64 {
	// Map [0..dim] -> canonical 24x24 Leash Hound silhouette (<= 3 clean strokes)
	vx := (px / dim) * 24.0
	vy := (py / dim) * 24.0
	aa := 24.0 / dim * 0.55

	// 1. Guard-dog head silhouette outline (stroke-width=1.75 -> halfWidth=0.875)
	_, dHeadEdge := sdPolygon(vx, vy, trayHeadPts)
	dHeadStroke := dHeadEdge - 0.875

	// 2. Collar bar (x=7.8..16.2, y=18.4, stroke-width=1.9 -> r=0.95)
	dCollar := sdCapsule(vx, vy, 7.8, 18.4, 16.2, 18.4, 0.95)

	// 3. Leash ring dot (cx=12.0, cy=20.7, r=1.45)
	dRing := math.Hypot(vx-12.0, vy-20.7) - 1.45

	d := math.Min(dHeadStroke, math.Min(dCollar, dRing))
	return covFromSDF(d, aa)
}

func renderTrayTemplateIcon(dim int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, dim, dim))
	const samples = 6
	invN := 1.0 / float64(samples*samples)
	dimF := float64(dim)
	for y := 0; y < dim; y++ {
		for x := 0; x < dim; x++ {
			aSum := 0.0
			for sy := 0; sy < samples; sy++ {
				for sx := 0; sx < samples; sx++ {
					px := float64(x) + (float64(sx)+0.5)/float64(samples)
					py := float64(y) + (float64(sy)+0.5)/float64(samples)
					aSum += sampleTrayTemplatePixel(px, py, dimF)
				}
			}
			a := aSum * invN
			img.SetNRGBA(x, y, color.NRGBA{R: 0, G: 0, B: 0, A: clampByte(a)})
		}
	}
	return img
}

func renderIcon(dim int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, dim, dim))
	samples := subSamples
	if dim <= 64 {
		samples = 6 // extra supersampling for crisp 16/24/32/48px Windows taskbar & corner icons
	}
	invN := 1.0 / float64(samples*samples)
	dimF := float64(dim)

	for y := 0; y < dim; y++ {
		for x := 0; x < dim; x++ {
			var rSum, gSum, bSum, aSum float64
			for sy := 0; sy < samples; sy++ {
				for sx := 0; sx < samples; sx++ {
					px := float64(x) + (float64(sx)+0.5)/float64(samples)
					py := float64(y) + (float64(sy)+0.5)/float64(samples)
					s := samplePixel(px, py, dimF)
					rSum += s.r * s.a
					gSum += s.g * s.a
					bSum += s.b * s.a
					aSum += s.a
				}
			}
			a := aSum * invN
			var r, g, b float64
			if a > 1e-6 {
				r = (rSum * invN) / a
				g = (gSum * invN) / a
				b = (bSum * invN) / a
			}
			img.SetNRGBA(x, y, color.NRGBA{
				R: clampByte(r),
				G: clampByte(g),
				B: clampByte(b),
				A: clampByte(a),
			})
		}
	}
	return img
}

func clampByte(v float64) uint8 {
	if v <= 0 {
		return 0
	}
	if v >= 1 {
		return 255
	}
	return uint8(math.Round(v * 255.0))
}
