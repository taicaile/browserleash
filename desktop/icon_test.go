package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

// TestWindowsLeashHoundICOEmbedded verifies that:
// 1. desktop/build/windows/icon.ico is tracked and decodes as a valid 7-size (16..256) PNG-in-ICO with Leash Hound + emerald collar pixels.
// 2. desktop/rsrc_windows_amd64.syso and desktop/rsrc_windows_arm64.syso are valid COFF .rsrc object files
//    embedding RT_ICON (3) frames 1..7, RT_GROUP_ICON (14) ID 3 (Wails AppIconID), RT_VERSION (16) ID 1
//    matching desktop/build/windows/info.json ProductVersion, and RT_MANIFEST (24) ID 1,
//    so BOTH standalone `go build` AND `wails build -s -nopackage` embed the Leash Hound icon + version info.
func TestWindowsLeashHoundICOEmbedded(t *testing.T) {
	icoPath := filepath.Join("build", "windows", "icon.ico")
	raw, err := os.ReadFile(icoPath)
	if err != nil {
		t.Fatalf("read %s: %v", icoPath, err)
	}
	if len(raw) < 6 {
		t.Fatalf("%s too short: %d bytes", icoPath, len(raw))
	}

	reserved := binary.LittleEndian.Uint16(raw[0:2])
	iconType := binary.LittleEndian.Uint16(raw[2:4])
	count := int(binary.LittleEndian.Uint16(raw[4:6]))
	if reserved != 0 || iconType != 1 {
		t.Fatalf("invalid ICO header: reserved=%d type=%d (want 0, 1)", reserved, iconType)
	}
	wantSizes := map[int]bool{16: false, 24: false, 32: false, 48: false, 64: false, 128: false, 256: false}
	if count < len(wantSizes) {
		t.Fatalf("expected at least %d icon frames in %s, got %d", len(wantSizes), icoPath, count)
	}
	if len(raw) < 6+count*16 {
		t.Fatalf("truncated ICO directory: len=%d count=%d", len(raw), count)
	}

	icoFrames := make([][]byte, 0, count)
	for i := 0; i < count; i++ {
		off := 6 + i*16
		w := int(raw[off])
		if w == 0 {
			w = 256
		}
		h := int(raw[off+1])
		if h == 0 {
			h = 256
		}
		byteCount := int(binary.LittleEndian.Uint32(raw[off+8 : off+12]))
		imgOffset := int(binary.LittleEndian.Uint32(raw[off+12 : off+16]))
		if imgOffset < 6+count*16 || imgOffset+byteCount > len(raw) {
			t.Fatalf("frame %d (%dx%d) out of bounds: offset=%d size=%d total=%d", i, w, h, imgOffset, byteCount, len(raw))
		}
		frameBytes := raw[imgOffset : imgOffset+byteCount]
		icoFrames = append(icoFrames, frameBytes)
		assertEmeraldPNGFrame(t, i, w, h, frameBytes)
		if _, tracked := wantSizes[w]; tracked {
			wantSizes[w] = true
		}
	}

	for sz, found := range wantSizes {
		if !found {
			t.Fatalf("missing required Windows ICO size %dx%d in %s", sz, sz, icoPath)
		}
	}

	// Verify both Windows COFF .syso resource objects (amd64 + arm64) embed the exact 7 Leash Hound PNG frames.
	infoRaw, err := os.ReadFile(filepath.Join("build", "windows", "info.json"))
	if err != nil {
		t.Fatalf("read build/windows/info.json: %v", err)
	}
	var infoDoc struct {
		Fixed struct {
			FileVersion string `json:"file_version"`
		} `json:"fixed"`
		Info map[string]struct {
			ProductVersion string `json:"ProductVersion"`
			ProductName    string `json:"ProductName"`
		} `json:"info"`
	}
	if err := json.Unmarshal(infoRaw, &infoDoc); err != nil {
		t.Fatalf("parse build/windows/info.json: %v", err)
	}
	wantProdVer := infoDoc.Info["0000"].ProductVersion
	wantFileVer := infoDoc.Fixed.FileVersion + ".0"
	wantProdName := infoDoc.Info["0000"].ProductName

	for _, tc := range []struct {
		file      string
		machine   uint16
		relocType uint16
	}{
		{file: "rsrc_windows_amd64.syso", machine: 0x8664, relocType: 0x0003},
		{file: "rsrc_windows_arm64.syso", machine: 0xAA64, relocType: 0x0002},
	} {
		t.Run(tc.file, func(t *testing.T) {
			verifyWindowsCOFFRsrcSYSO(t, tc.file, tc.machine, tc.relocType, icoFrames, wantProdVer, wantFileVer, wantProdName)
		})
	}
}

// TestGenerateIconSYSOPrereleaseProductVersion verifies that `generate_icon.go -syso-only`
// encodes prerelease SemVer strings (e.g. 0.2.0-rc.1) verbatim into RT_VERSION ProductVersion
// while keeping VS_FIXEDFILEINFO numeric (0.2.0.0) so prerelease Windows builds pass release.yml.
func TestGenerateIconSYSOPrereleaseProductVersion(t *testing.T) {
	tmpDir := t.TempDir()
	rcInfoPath := filepath.Join(tmpDir, "info.json")
	rcJSON := `{
  "fixed": { "file_version": "0.2.0" },
  "info": {
    "0000": {
      "ProductVersion": "0.2.0-rc.1",
      "CompanyName": "BrowserLeash",
      "FileDescription": "Permission Firewall for AI in Chrome.",
      "LegalCopyright": "Copyright (c) 2026 taicaile. MIT License.",
      "ProductName": "BrowserLeash",
      "Comments": "Permission Firewall for AI in Chrome"
    }
  }
}`
	if err := os.WriteFile(rcInfoPath, []byte(rcJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(
		"go", "run", "./scripts/generate_icon.go",
		"-syso-only",
		"-info-json", rcInfoPath,
		"-ico", filepath.Join("build", "windows", "icon.ico"),
		"-out-dir", tmpDir,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("generate_icon.go -syso-only failed: %v\n%s", err, string(out))
	}

	icoRaw, err := os.ReadFile(filepath.Join("build", "windows", "icon.ico"))
	if err != nil {
		t.Fatal(err)
	}
	count := int(binary.LittleEndian.Uint16(icoRaw[4:6]))
	icoFrames := make([][]byte, 0, count)
	for i := 0; i < count; i++ {
		off := 6 + i*16
		sz := int(binary.LittleEndian.Uint32(icoRaw[off+8 : off+12]))
		imgOff := int(binary.LittleEndian.Uint32(icoRaw[off+12 : off+16]))
		icoFrames = append(icoFrames, icoRaw[imgOff:imgOff+sz])
	}

	verifyWindowsCOFFRsrcSYSO(t, filepath.Join(tmpDir, "rsrc_windows_amd64.syso"), 0x8664, 0x0003, icoFrames, "0.2.0-rc.1", "0.2.0.0", "BrowserLeash")
	verifyWindowsCOFFRsrcSYSO(t, filepath.Join(tmpDir, "rsrc_windows_arm64.syso"), 0xAA64, 0x0002, icoFrames, "0.2.0-rc.1", "0.2.0.0", "BrowserLeash")
}

// TestVersionStringTableRejectsSubstringVersion verifies exact ProductVersion, FileVersion, and
// ProductName parsing so tampered values (e.g. 10.2.0, FileVersion=10.2.0.0, ProductName=TestCDPProxy)
// never falsely satisfy expected 0.2.0 / 0.2.0.0 / CDPProxy metadata.
func TestVersionStringTableRejectsSubstringVersion(t *testing.T) {
	cases := []struct {
		name     string
		fileVer  string
		prodVer  string
		prodName string
		wantFile string
	}{
		{name: "ProductVersion_10_2_0", fileVer: "10.2.0", prodVer: "10.2.0", prodName: "BrowserLeash", wantFile: "10.2.0.0"},
		{name: "FileVersion_drift_10_2_0_0", fileVer: "10.2.0", prodVer: "0.2.0", prodName: "BrowserLeash", wantFile: "10.2.0.0"},
		{name: "ProductName_drift_TestBrowserLeash", fileVer: "0.2.0", prodVer: "0.2.0", prodName: "TestBrowserLeash", wantFile: "0.2.0.0"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			infoPath := filepath.Join(tmpDir, "info.json")
			infoJSON := `{
  "fixed": { "file_version": "` + tc.fileVer + `" },
  "info": {
    "0000": {
      "ProductVersion": "` + tc.prodVer + `",
      "CompanyName": "BrowserLeash",
      "FileDescription": "Permission Firewall for AI in Chrome.",
      "LegalCopyright": "Copyright (c) 2026 taicaile. MIT License.",
      "ProductName": "` + tc.prodName + `",
      "Comments": "Permission Firewall for AI in Chrome"
    }
  }
}`
			if err := os.WriteFile(infoPath, []byte(infoJSON), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(
				"go", "run", "./scripts/generate_icon.go",
				"-syso-only",
				"-info-json", infoPath,
				"-ico", filepath.Join("build", "windows", "icon.ico"),
				"-out-dir", tmpDir,
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("generate_icon.go -syso-only failed: %v\n%s", err, string(out))
			}

			sysoPath := filepath.Join(tmpDir, "rsrc_windows_amd64.syso")
			rsrc := extractCOFFRsrcSection(t, sysoPath)
			verPayload := extractRTVersionPayload(t, sysoPath, rsrc)
			gotStrings := parseVersionStringTable(t, sysoPath, verPayload)
			if gotStrings["ProductVersion"] != tc.prodVer {
				t.Fatalf("exact ProductVersion = %q, want %q", gotStrings["ProductVersion"], tc.prodVer)
			}
			if gotStrings["FileVersion"] != tc.wantFile {
				t.Fatalf("exact FileVersion = %q, want %q", gotStrings["FileVersion"], tc.wantFile)
			}
			if gotStrings["ProductName"] != tc.prodName {
				t.Fatalf("exact ProductName = %q, want %q", gotStrings["ProductName"], tc.prodName)
			}
			// Confirm at least one of the 3 canonical fields strictly differs from (0.2.0, 0.2.0.0, BrowserLeash).
			if gotStrings["ProductVersion"] == "0.2.0" &&
				gotStrings["FileVersion"] == "0.2.0.0" &&
				gotStrings["ProductName"] == "BrowserLeash" {
				t.Fatalf("tampered case %s unexpectedly matched canonical tuple", tc.name)
			}
		})
	}
}

func extractCOFFRsrcSection(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if len(raw) < 60 {
		t.Fatalf("%s too short: %d", path, len(raw))
	}
	sizeOfRawData := binary.LittleEndian.Uint32(raw[36:40])
	ptrToRawData := binary.LittleEndian.Uint32(raw[40:44])
	if uint64(ptrToRawData)+uint64(sizeOfRawData) > uint64(len(raw)) {
		t.Fatalf("%s .rsrc out of bounds", path)
	}
	return raw[ptrToRawData : ptrToRawData+sizeOfRawData]
}

func extractRTVersionPayload(t *testing.T, path string, rsrc []byte) []byte {
	t.Helper()
	readDir := func(off uint32) []struct {
		id       uint32
		val      uint32
		isSubdir bool
	} {
		named := int(binary.LittleEndian.Uint16(rsrc[off+12 : off+14]))
		ids := int(binary.LittleEndian.Uint16(rsrc[off+14 : off+16]))
		out := make([]struct {
			id       uint32
			val      uint32
			isSubdir bool
		}, 0, named+ids)
		for i := 0; i < named+ids; i++ {
			eOff := off + 16 + uint32(i*8)
			id := binary.LittleEndian.Uint32(rsrc[eOff : eOff+4])
			rawVal := binary.LittleEndian.Uint32(rsrc[eOff+4 : eOff+8])
			out = append(out, struct {
				id       uint32
				val      uint32
				isSubdir bool
			}{id: id, val: rawVal & 0x7FFFFFFF, isSubdir: (rawVal & 0x80000000) != 0})
		}
		return out
	}
	for _, te := range readDir(0) {
		if te.id != 16 || !te.isSubdir {
			continue
		}
		for _, ne := range readDir(te.val) {
			if ne.id != 1 || !ne.isSubdir {
				continue
			}
			for _, le := range readDir(ne.val) {
				if le.isSubdir {
					continue
				}
				dOff := le.val
				dataOff := binary.LittleEndian.Uint32(rsrc[dOff : dOff+4])
				dataSz := binary.LittleEndian.Uint32(rsrc[dOff+4 : dOff+8])
				return rsrc[dataOff : dataOff+dataSz]
			}
		}
	}
	t.Fatalf("%s missing RT_VERSION ID 1", path)
	return nil
}

func decodeUTF16LEFixed(raw []byte) string {
	n := len(raw) / 2
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = binary.LittleEndian.Uint16(raw[i*2 : i*2+2])
	}
	if len(u) > 0 && u[len(u)-1] == 0 {
		u = u[:len(u)-1]
	}
	return string(utf16.Decode(u))
}

func parseVersionStringTable(t *testing.T, path string, payload []byte) map[string]string {
	t.Helper()
	align4 := func(n int) int { return (n + 3) &^ 3 }
	readUTF16Nul := func(off, limit int) (string, int) {
		end := off
		for end+1 < limit {
			if payload[end] == 0 && payload[end+1] == 0 {
				return decodeUTF16LEFixed(payload[off:end]), end + 2
			}
			end += 2
		}
		t.Fatalf("%s unterminated UTF-16LE key in RT_VERSION at offset %d", path, off)
		return "", limit
	}
	parseBlock := func(off, limit int) (key string, wType uint16, val []byte, childOff, blockEnd int) {
		if off+6 > limit {
			t.Fatalf("%s truncated RT_VERSION block at %d", path, off)
		}
		wLen := int(binary.LittleEndian.Uint16(payload[off : off+2]))
		wValLen := int(binary.LittleEndian.Uint16(payload[off+2 : off+4]))
		wType = binary.LittleEndian.Uint16(payload[off+4 : off+6])
		if wLen < 6 || off+wLen > limit {
			t.Fatalf("%s invalid RT_VERSION block wLength=%d at %d (limit=%d)", path, wLen, off, limit)
		}
		blockEnd = off + wLen
		var pos int
		key, pos = readUTF16Nul(off+6, blockEnd)
		pos = off + align4(pos-off)
		valByteLen := wValLen
		if wType == 1 {
			valByteLen = wValLen * 2
		}
		if pos+valByteLen > blockEnd {
			t.Fatalf("%s RT_VERSION block value out of bounds for key %q", path, key)
		}
		val = payload[pos : pos+valByteLen]
		childOff = off + align4((pos+valByteLen)-off)
		return
	}

	rootKey, _, _, childOff, rootEnd := parseBlock(0, len(payload))
	if rootKey != "VS_VERSION_INFO" {
		t.Fatalf("%s RT_VERSION root key = %q, want VS_VERSION_INFO", path, rootKey)
	}
	out := make(map[string]string)
	for cur := childOff; cur < rootEnd; {
		k1, _, _, c1, e1 := parseBlock(cur, rootEnd)
		if k1 == "StringFileInfo" {
			for tcur := c1; tcur < e1; {
				_, _, _, c2, e2 := parseBlock(tcur, e1)
				for scur := c2; scur < e2; {
					sk, stype, sval, _, se := parseBlock(scur, e2)
					if stype == 1 {
						out[sk] = decodeUTF16LEFixed(sval)
					}
					scur = align4(se)
				}
				tcur = align4(e2)
			}
		}
		cur = align4(e1)
	}
	return out
}

func assertEmeraldPNGFrame(t *testing.T, idx, wantW, wantH int, frameBytes []byte) {
	t.Helper()
	img, err := png.Decode(bytes.NewReader(frameBytes))
	if err != nil {
		t.Fatalf("frame %d (%dx%d) is not valid PNG-in-ICO: %v", idx, wantW, wantH, err)
	}
	b := img.Bounds()
	if b.Dx() != wantW || b.Dy() != wantH {
		t.Fatalf("frame %d decoded dimensions %dx%d != expected %dx%d", idx, b.Dx(), b.Dy(), wantW, wantH)
	}
	greenPixels := 0
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			r, g, bl, a := img.At(x, y).RGBA()
			if a > 0x8000 && g > r && g > bl {
				greenPixels++
			}
		}
	}
	if greenPixels == 0 {
		t.Fatalf("frame %d (%dx%d) has zero emerald green pixels", idx, wantW, wantH)
	}
}

func verifyWindowsCOFFRsrcSYSO(t *testing.T, path string, wantMachine, wantRelocType uint16, icoFrames [][]byte, wantProductVersion, wantFileVersion, wantProductName string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if len(raw) < 60 {
		t.Fatalf("%s too short for COFF header + section header: %d bytes", path, len(raw))
	}

	machine := binary.LittleEndian.Uint16(raw[0:2])
	numSections := binary.LittleEndian.Uint16(raw[2:4])
	if machine != wantMachine {
		t.Fatalf("%s COFF machine = 0x%04x, want 0x%04x", path, machine, wantMachine)
	}
	if numSections != 1 {
		t.Fatalf("%s NumberOfSections = %d, want 1", path, numSections)
	}

	secName := strings.TrimRight(string(raw[20:28]), "\x00")
	if secName != ".rsrc" {
		t.Fatalf("%s section name = %q, want .rsrc", path, secName)
	}
	sizeOfRawData := binary.LittleEndian.Uint32(raw[36:40])
	ptrToRawData := binary.LittleEndian.Uint32(raw[40:44])
	ptrToRelocs := binary.LittleEndian.Uint32(raw[44:48])
	numRelocs := int(binary.LittleEndian.Uint16(raw[52:54]))
	if uint64(ptrToRawData)+uint64(sizeOfRawData) > uint64(len(raw)) {
		t.Fatalf("%s .rsrc raw data out of bounds", path)
	}
	rsrc := raw[ptrToRawData : ptrToRawData+sizeOfRawData]

	// Verify relocation entries use the expected ADDR32NB type.
	if numRelocs < len(icoFrames)+3 {
		t.Fatalf("%s relocations = %d, want at least %d", path, numRelocs, len(icoFrames)+3)
	}
	for i := 0; i < numRelocs; i++ {
		off := int(ptrToRelocs) + i*10
		if off+10 > len(raw) {
			t.Fatalf("%s relocation %d out of bounds", path, i)
		}
		rType := binary.LittleEndian.Uint16(raw[off+8 : off+10])
		if rType != wantRelocType {
			t.Fatalf("%s relocation %d type = 0x%04x, want 0x%04x", path, i, rType, wantRelocType)
		}
	}

	// Parse 3-level .rsrc directory tree: Type -> ID -> Lang -> DataEntry.
	readDir := func(off uint32) []struct {
		id       uint32
		val      uint32
		isSubdir bool
	} {
		if int(off)+16 > len(rsrc) {
			t.Fatalf("%s resource dir at %d out of bounds", path, off)
		}
		named := int(binary.LittleEndian.Uint16(rsrc[off+12 : off+14]))
		ids := int(binary.LittleEndian.Uint16(rsrc[off+14 : off+16]))
		total := named + ids
		out := make([]struct {
			id       uint32
			val      uint32
			isSubdir bool
		}, 0, total)
		for i := 0; i < total; i++ {
			eOff := off + 16 + uint32(i*8)
			id := binary.LittleEndian.Uint32(rsrc[eOff : eOff+4])
			rawVal := binary.LittleEndian.Uint32(rsrc[eOff+4 : eOff+8])
			out = append(out, struct {
				id       uint32
				val      uint32
				isSubdir bool
			}{
				id:       id,
				val:      rawVal & 0x7FFFFFFF,
				isSubdir: (rawVal & 0x80000000) != 0,
			})
		}
		return out
	}

	foundIcons := map[uint32][]byte{}
	foundGroupIconID3 := false
	foundVersionID1 := false
	foundManifestID1 := false

	for _, tEntry := range readDir(0) {
		if !tEntry.isSubdir {
			t.Fatalf("%s top-level type %d is not a directory", path, tEntry.id)
		}
		for _, nEntry := range readDir(tEntry.val) {
			if !nEntry.isSubdir {
				t.Fatalf("%s type %d name %d is not a directory", path, tEntry.id, nEntry.id)
			}
			for _, lEntry := range readDir(nEntry.val) {
				if lEntry.isSubdir {
					t.Fatalf("%s leaf unexpectedly a directory", path)
				}
				dOff := lEntry.val
				dataOff := binary.LittleEndian.Uint32(rsrc[dOff : dOff+4])
				dataSz := binary.LittleEndian.Uint32(rsrc[dOff+4 : dOff+8])
				if int(dataOff)+int(dataSz) > len(rsrc) {
					t.Fatalf("%s resource payload out of bounds: off=%d sz=%d", path, dataOff, dataSz)
				}
				payload := rsrc[dataOff : dataOff+dataSz]
				switch tEntry.id {
				case 3: // RT_ICON
					foundIcons[nEntry.id] = payload
				case 14: // RT_GROUP_ICON
					if nEntry.id == 3 {
						foundGroupIconID3 = true
						if len(payload) < 6+len(icoFrames)*14 {
							t.Fatalf("%s RT_GROUP_ICON payload too short: %d", path, len(payload))
						}
						if gotCount := int(binary.LittleEndian.Uint16(payload[4:6])); gotCount != len(icoFrames) {
							t.Fatalf("%s RT_GROUP_ICON count = %d, want %d", path, gotCount, len(icoFrames))
						}
					}
				case 16: // RT_VERSION
					if nEntry.id == 1 {
						fixedSig := []byte{0xBD, 0x04, 0xEF, 0xFE} // 0xFEEF04BD little-endian
						if !bytes.Contains(payload, fixedSig) {
							t.Fatalf("%s RT_VERSION missing VS_FIXEDFILEINFO signature 0xFEEF04BD", path)
						}
						verStrings := parseVersionStringTable(t, path, payload)
						if got := verStrings["ProductVersion"]; got != wantProductVersion {
							t.Fatalf("%s RT_VERSION exact ProductVersion = %q, want %q", path, got, wantProductVersion)
						}
						if got := verStrings["FileVersion"]; got != wantFileVersion {
							t.Fatalf("%s RT_VERSION exact FileVersion = %q, want %q", path, got, wantFileVersion)
						}
						if got := verStrings["ProductName"]; got != wantProductName {
							t.Fatalf("%s RT_VERSION exact ProductName = %q, want %q", path, got, wantProductName)
						}
						foundVersionID1 = true
					}
				case 24: // RT_MANIFEST
					if nEntry.id == 1 && strings.Contains(string(payload), "permonitorv2") {
						foundManifestID1 = true
					}
				}
			}
		}
	}

	if !foundGroupIconID3 {
		t.Fatalf("%s missing RT_GROUP_ICON ID 3 (Wails AppIconID)", path)
	}
	if !foundVersionID1 {
		t.Fatalf("%s missing RT_VERSION ID 1 (VS_VERSIONINFO)", path)
	}
	if !foundManifestID1 {
		t.Fatalf("%s missing RT_MANIFEST ID 1 with permonitorv2 DPI awareness", path)
	}
	if len(foundIcons) != len(icoFrames) {
		t.Fatalf("%s embedded %d RT_ICON frames, want %d", path, len(foundIcons), len(icoFrames))
	}
	for i, wantFrame := range icoFrames {
		got, ok := foundIcons[uint32(i+1)]
		if !ok {
			t.Fatalf("%s missing RT_ICON ID %d", path, i+1)
		}
		if !bytes.Equal(got, wantFrame) {
			t.Fatalf("%s RT_ICON ID %d bytes do not match desktop/build/windows/icon.ico frame %d", path, i+1, i)
		}
	}
}
