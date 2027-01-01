package controller

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sort"
)

type jsonMemberSpan struct {
	key      string
	keyStart int
	keyEnd   int
	colonOff int
	valStart int
	valEnd   int
}

type jsonObjectSpan struct {
	openBrace  int
	closeBrace int
	members    []jsonMemberSpan
}

type bytesReplacement struct {
	start int
	end   int
	data  []byte
}

func applyBytesReplacements(src []byte, reps []bytesReplacement) []byte {
	if len(reps) == 0 {
		return append([]byte(nil), src...)
	}
	sorted := append([]bytesReplacement(nil), reps...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].start != sorted[j].start {
			return sorted[i].start > sorted[j].start
		}
		return sorted[i].end > sorted[j].end
	})
	out := append([]byte(nil), src...)
	for _, r := range sorted {
		next := make([]byte, 0, len(out)-(r.end-r.start)+len(r.data))
		next = append(next, out[:r.start]...)
		next = append(next, r.data...)
		next = append(next, out[r.end:]...)
		out = next
	}
	return out
}

func skipJSONWS(src []byte, pos int) int {
	for pos < len(src) {
		switch src[pos] {
		case ' ', '\t', '\r', '\n':
			pos++
		default:
			return pos
		}
	}
	return pos
}

func scanJSONStringRaw(src []byte, pos int) (int, error) {
	if pos >= len(src) || src[pos] != '"' {
		return 0, errors.New("expected JSON string")
	}
	pos++
	for pos < len(src) {
		b := src[pos]
		if b == '"' {
			return pos + 1, nil
		}
		if b < 0x20 {
			return 0, errors.New("unescaped control character in JSON string")
		}
		if b == '\\' {
			pos++
			if pos >= len(src) {
				return 0, errors.New("unterminated escape in JSON string")
			}
			esc := src[pos]
			switch esc {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				pos++
			case 'u':
				if pos+5 > len(src) {
					return 0, errors.New("unterminated unicode escape in JSON string")
				}
				for k := 1; k <= 4; k++ {
					h := src[pos+k]
					isHex := (h >= '0' && h <= '9') || (h >= 'a' && h <= 'f') || (h >= 'A' && h <= 'F')
					if !isHex {
						return 0, errors.New("invalid unicode escape in JSON string")
					}
				}
				pos += 5
			default:
				return 0, errors.New("invalid escape character in JSON string")
			}
			continue
		}
		pos++
	}
	return 0, errors.New("unterminated JSON string")
}

func scanJSONValueRaw(src []byte, pos int) (int, error) {
	pos = skipJSONWS(src, pos)
	if pos >= len(src) {
		return 0, errors.New("unexpected end of JSON value")
	}
	switch src[pos] {
	case '"':
		return scanJSONStringRaw(src, pos)
	case '{':
		obj, err := scanJSONObjectSpan(src, pos)
		if err != nil {
			return 0, err
		}
		return obj.closeBrace + 1, nil
	case '[':
		pos++
		pos = skipJSONWS(src, pos)
		if pos < len(src) && src[pos] == ']' {
			return pos + 1, nil
		}
		for {
			end, err := scanJSONValueRaw(src, pos)
			if err != nil {
				return 0, err
			}
			pos = skipJSONWS(src, end)
			if pos >= len(src) {
				return 0, errors.New("unclosed JSON array")
			}
			if src[pos] == ',' {
				pos++
				continue
			}
			if src[pos] == ']' {
				return pos + 1, nil
			}
			return 0, errors.New("invalid JSON array delimiter")
		}
	case 't':
		if bytes.HasPrefix(src[pos:], []byte("true")) {
			return pos + 4, nil
		}
		return 0, errors.New("invalid JSON literal")
	case 'f':
		if bytes.HasPrefix(src[pos:], []byte("false")) {
			return pos + 5, nil
		}
		return 0, errors.New("invalid JSON literal")
	case 'n':
		if bytes.HasPrefix(src[pos:], []byte("null")) {
			return pos + 4, nil
		}
		return 0, errors.New("invalid JSON literal")
	default:
		// JSON number
		start := pos
		if src[pos] == '-' {
			pos++
		}
		if pos >= len(src) {
			return 0, errors.New("invalid JSON number")
		}
		if src[pos] == '0' {
			pos++
		} else if src[pos] >= '1' && src[pos] <= '9' {
			for pos < len(src) && src[pos] >= '0' && src[pos] <= '9' {
				pos++
			}
		} else {
			return 0, errors.New("invalid JSON token")
		}
		if pos < len(src) && src[pos] == '.' {
			pos++
			if pos >= len(src) || src[pos] < '0' || src[pos] > '9' {
				return 0, errors.New("invalid JSON fraction")
			}
			for pos < len(src) && src[pos] >= '0' && src[pos] <= '9' {
				pos++
			}
		}
		if pos < len(src) && (src[pos] == 'e' || src[pos] == 'E') {
			pos++
			if pos < len(src) && (src[pos] == '+' || src[pos] == '-') {
				pos++
			}
			if pos >= len(src) || src[pos] < '0' || src[pos] > '9' {
				return 0, errors.New("invalid JSON exponent")
			}
			for pos < len(src) && src[pos] >= '0' && src[pos] <= '9' {
				pos++
			}
		}
		if pos == start {
			return 0, errors.New("invalid JSON value")
		}
		return pos, nil
	}
}

func scanJSONObjectSpan(src []byte, pos int) (jsonObjectSpan, error) {
	pos = skipJSONWS(src, pos)
	if pos >= len(src) || src[pos] != '{' {
		return jsonObjectSpan{}, errors.New("expected JSON object")
	}
	obj := jsonObjectSpan{openBrace: pos}
	pos = skipJSONWS(src, pos+1)
	if pos < len(src) && src[pos] == '}' {
		obj.closeBrace = pos
		return obj, nil
	}
	for {
		pos = skipJSONWS(src, pos)
		keyStart := pos
		keyEnd, err := scanJSONStringRaw(src, pos)
		if err != nil {
			return jsonObjectSpan{}, err
		}
		var key string
		if err := json.Unmarshal(src[keyStart:keyEnd], &key); err != nil {
			return jsonObjectSpan{}, err
		}
		pos = skipJSONWS(src, keyEnd)
		if pos >= len(src) || src[pos] != ':' {
			return jsonObjectSpan{}, errors.New("expected ':' after JSON key")
		}
		colonOff := pos
		valStart := skipJSONWS(src, colonOff+1)
		valEnd, err := scanJSONValueRaw(src, valStart)
		if err != nil {
			return jsonObjectSpan{}, err
		}
		obj.members = append(obj.members, jsonMemberSpan{
			key:      key,
			keyStart: keyStart,
			keyEnd:   keyEnd,
			colonOff: colonOff,
			valStart: valStart,
			valEnd:   valEnd,
		})
		pos = skipJSONWS(src, valEnd)
		if pos >= len(src) {
			return jsonObjectSpan{}, errors.New("unclosed JSON object")
		}
		if src[pos] == ',' {
			pos++
			continue
		}
		if src[pos] == '}' {
			obj.closeBrace = pos
			return obj, nil
		}
		return jsonObjectSpan{}, errors.New("expected ',' or '}' in JSON object")
	}
}

func scanRootJSONObjectSpan(src []byte) (jsonObjectSpan, error) {
	pos := 0
	if bytes.HasPrefix(src, []byte{0xef, 0xbb, 0xbf}) {
		pos = 3
	}
	obj, err := scanJSONObjectSpan(src, pos)
	if err != nil {
		return jsonObjectSpan{}, err
	}
	tail := skipJSONWS(src, obj.closeBrace+1)
	if tail != len(src) {
		return jsonObjectSpan{}, errors.New("unexpected trailing JSON data")
	}
	return obj, nil
}

func findJSONMemberIndex(obj jsonObjectSpan, key string) int {
	for i := range obj.members {
		if obj.members[i].key == key {
			return i
		}
	}
	return -1
}

func isAtLineIndent(src []byte, pos int) (int, bool) {
	i := pos
	for i > 0 && (src[i-1] == ' ' || src[i-1] == '\t') {
		i--
	}
	if i == 0 || src[i-1] == '\n' {
		return i, true
	}
	return pos, false
}

// deleteJSONMemberLossless surgically removes a single member from obj while preserving
// every byte outside the removed member (indentation, key order, escapes, unrelated UTF-8 bytes).
func deleteJSONMemberLossless(src []byte, obj jsonObjectSpan, idx int) []byte {
	if idx < 0 || idx >= len(obj.members) {
		return append([]byte(nil), src...)
	}
	if len(obj.members) == 1 {
		return applyBytesReplacements(src, []bytesReplacement{{
			start: obj.openBrace + 1,
			end:   obj.closeBrace,
			data:  nil,
		}})
	}
	if idx == len(obj.members)-1 {
		prev := obj.members[idx-1]
		cur := obj.members[idx]
		return applyBytesReplacements(src, []bytesReplacement{{
			start: prev.valEnd,
			end:   cur.valEnd,
			data:  nil,
		}})
	}
	cur := obj.members[idx]
	next := obj.members[idx+1]
	curLineStart, curOwnLine := isAtLineIndent(src, cur.keyStart)
	nextLineStart, nextOwnLine := isAtLineIndent(src, next.keyStart)
	if curOwnLine && nextOwnLine {
		return applyBytesReplacements(src, []bytesReplacement{{
			start: curLineStart,
			end:   nextLineStart,
			data:  nil,
		}})
	}
	return applyBytesReplacements(src, []bytesReplacement{{
		start: cur.keyStart,
		end:   next.keyStart,
		data:  nil,
	}})
}

// insertJSONMemberLossless inserts a new `"key": <rawVal>` member at the end of obj
// matching the object's existing indentation style without touching any sibling bytes.
func insertJSONMemberLossless(src []byte, obj jsonObjectSpan, key string, rawVal []byte) ([]byte, error) {
	keyBytes, err := encodeJSONNoEscape(key)
	if err != nil {
		return nil, err
	}
	newline := "\n"
	if bytes.Contains(src, []byte("\r\n")) {
		newline = "\r\n"
	}
	if len(obj.members) == 0 {
		ins := make([]byte, 0, len(keyBytes)+len(rawVal)+4)
		ins = append(ins, keyBytes...)
		ins = append(ins, ':', ' ')
		ins = append(ins, rawVal...)
		return applyBytesReplacements(src, []bytesReplacement{{
			start: obj.openBrace + 1,
			end:   obj.closeBrace,
			data:  ins,
		}}), nil
	}
	last := obj.members[len(obj.members)-1]
	if ls, ownLine := isAtLineIndent(src, last.keyStart); ownLine {
		indent := src[ls:last.keyStart]
		ins := make([]byte, 0, 1+len(newline)+len(indent)+len(keyBytes)+2+len(rawVal))
		ins = append(ins, ',')
		ins = append(ins, newline...)
		ins = append(ins, indent...)
		ins = append(ins, keyBytes...)
		ins = append(ins, ':', ' ')
		ins = append(ins, rawVal...)
		return applyBytesReplacements(src, []bytesReplacement{{
			start: last.valEnd,
			end:   last.valEnd,
			data:  ins,
		}}), nil
	}
	// Compact / single-line object
	ins := make([]byte, 0, 2+len(keyBytes)+2+len(rawVal))
	ins = append(ins, ',')
	if last.valStart > last.colonOff+1 {
		ins = append(ins, ' ')
	}
	ins = append(ins, keyBytes...)
	ins = append(ins, ':')
	if last.valStart > last.colonOff+1 {
		ins = append(ins, ' ')
	}
	ins = append(ins, rawVal...)
	return applyBytesReplacements(src, []bytesReplacement{{
		start: last.valEnd,
		end:   last.valEnd,
		data:  ins,
	}}), nil
}

// extractJSONEntryRawSpans locates mcpServers[targetKey] in raw JSON bytes and captures
// exact raw byte slices for the entry's command and args values (for lossless restore).
func extractJSONEntryRawSpans(raw []byte, targetKey string) (rawCmd []byte, hasCmd bool, rawArgs []byte, hasArgs bool, argsStart int, ok bool) {
	rootObj, err := scanRootJSONObjectSpan(raw)
	if err != nil {
		return nil, false, nil, false, 0, false
	}
	sIdx := findJSONMemberIndex(rootObj, "mcpServers")
	if sIdx < 0 {
		return nil, false, nil, false, 0, false
	}
	serversObj, err := scanJSONObjectSpan(raw, rootObj.members[sIdx].valStart)
	if err != nil {
		return nil, false, nil, false, 0, false
	}
	eIdx := findJSONMemberIndex(serversObj, targetKey)
	if eIdx < 0 {
		return nil, false, nil, false, 0, false
	}
	entryObj, err := scanJSONObjectSpan(raw, serversObj.members[eIdx].valStart)
	if err != nil {
		return nil, false, nil, false, 0, false
	}
	if cIdx := findJSONMemberIndex(entryObj, "command"); cIdx >= 0 {
		rawCmd = append([]byte(nil), raw[entryObj.members[cIdx].valStart:entryObj.members[cIdx].valEnd]...)
		hasCmd = true
	}
	if aIdx := findJSONMemberIndex(entryObj, "args"); aIdx >= 0 {
		argsStart = entryObj.members[aIdx].valStart
		rawArgs = append([]byte(nil), raw[argsStart:entryObj.members[aIdx].valEnd]...)
		hasArgs = true
	}
	return rawCmd, hasCmd, rawArgs, hasArgs, argsStart, true
}

func isValidJSONValueBytes(raw []byte) bool {
	if len(bytes.TrimSpace(raw)) == 0 {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if _, err := decodeStrictJSONValue(dec); err != nil {
		return false
	}
	_, err := dec.Token()
	return errors.Is(err, io.EOF)
}

// patchJSONMCPServerRestoreLossless surgically restores ONLY the target MCP server's
// command and args inside raw JSON bytes without touching any byte outside that server entry
// and WITHOUT resurrecting unrelated fields (such as env/credentials) that the user edited
// or deleted while connected.
func patchJSONMCPServerRestoreLossless(
	src []byte,
	targetKey string,
	priorCmd string,
	priorRawCmd []byte,
	priorHasCmd bool,
	priorArgs []string,
	priorRawArgs []byte,
	priorHasArgs bool,
) ([]byte, error) {
	out := append([]byte(nil), src...)

	rescanEntry := func(buf []byte) (jsonObjectSpan, error) {
		rootObj, err := scanRootJSONObjectSpan(buf)
		if err != nil {
			return jsonObjectSpan{}, err
		}
		sIdx := findJSONMemberIndex(rootObj, "mcpServers")
		if sIdx < 0 {
			return jsonObjectSpan{}, errors.New("missing mcpServers")
		}
		serversObj, err := scanJSONObjectSpan(buf, rootObj.members[sIdx].valStart)
		if err != nil {
			return jsonObjectSpan{}, err
		}
		eIdx := findJSONMemberIndex(serversObj, targetKey)
		if eIdx < 0 {
			return jsonObjectSpan{}, errors.New("missing target MCP server")
		}
		return scanJSONObjectSpan(buf, serversObj.members[eIdx].valStart)
	}

	// Determine desired raw JSON bytes for command & args strictly from the recorded baseline.
	wantCmd := priorHasCmd
	cmdRaw := priorRawCmd
	if wantCmd && !isValidJSONValueBytes(cmdRaw) {
		enc, err := encodeJSONNoEscape(priorCmd)
		if err != nil {
			return nil, err
		}
		cmdRaw = enc
	}

	wantArgs := priorHasArgs
	argsRaw := priorRawArgs
	if wantArgs && !isValidJSONValueBytes(argsRaw) {
		enc, err := encodeJSONNoEscape(priorArgs)
		if err != nil {
			return nil, err
		}
		argsRaw = enc
	}

	// 1. Update / insert / delete "command"
	entryObj, err := rescanEntry(out)
	if err != nil {
		return nil, err
	}
	if cIdx := findJSONMemberIndex(entryObj, "command"); cIdx >= 0 {
		if wantCmd {
			out = applyBytesReplacements(out, []bytesReplacement{{
				start: entryObj.members[cIdx].valStart,
				end:   entryObj.members[cIdx].valEnd,
				data:  cmdRaw,
			}})
		} else {
			out = deleteJSONMemberLossless(out, entryObj, cIdx)
		}
	} else if wantCmd {
		out, err = insertJSONMemberLossless(out, entryObj, "command", cmdRaw)
		if err != nil {
			return nil, err
		}
	}

	// 2. Update / insert / delete "args"
	entryObj, err = rescanEntry(out)
	if err != nil {
		return nil, err
	}
	if aIdx := findJSONMemberIndex(entryObj, "args"); aIdx >= 0 {
		if wantArgs {
			out = applyBytesReplacements(out, []bytesReplacement{{
				start: entryObj.members[aIdx].valStart,
				end:   entryObj.members[aIdx].valEnd,
				data:  argsRaw,
			}})
		} else {
			out = deleteJSONMemberLossless(out, entryObj, aIdx)
		}
	} else if wantArgs {
		out, err = insertJSONMemberLossless(out, entryObj, "args", argsRaw)
		if err != nil {
			return nil, err
		}
	}

	return out, nil
}

// Reuse the same value-span editor in both directions. Only newly inserted
// members need formatting; never serialize the surrounding user document.
func patchJSONMCPServerUpsertLossless(src []byte, targetKey, browserURL string) ([]byte, error) {
	parent, err := scanRootJSONObjectSpan(src)
	if err != nil {
		return nil, err
	}
	args := []string{"-y", "chrome-devtools-mcp@latest", "--browserUrl", browserURL}
	key := targetKey
	var value any = struct {
		Command string   `json:"command"`
		Args    []string `json:"args"`
	}{"npx", args}
	if idx := findJSONMemberIndex(parent, "mcpServers"); idx < 0 {
		key = "mcpServers"
		value = map[string]any{targetKey: value}
	} else {
		parent, err = scanJSONObjectSpan(src, parent.members[idx].valStart)
		if err != nil {
			return nil, err
		}
		if findJSONMemberIndex(parent, targetKey) >= 0 {
			return patchJSONMCPServerRestoreLossless(src, targetKey, "npx", nil, true, args, nil, true)
		}
	}
	raw, err := encodeJSONNoEscape(value)
	if err != nil {
		return nil, err
	}
	if n := len(parent.members); n > 0 {
		offset := parent.members[n-1].keyStart
		if start, ownLine := isAtLineIndent(src, offset); ownLine {
			indent := src[start:offset]
			step := indent
			if key != "mcpServers" && len(step) >= 2 {
				step = step[:len(step)/2]
			}
			var pretty bytes.Buffer
			if err := json.Indent(&pretty, raw, string(indent), string(step)); err != nil {
				return nil, err
			}
			raw = pretty.Bytes()
			if bytes.Contains(src, []byte("\r\n")) {
				raw = bytes.ReplaceAll(raw, []byte("\n"), []byte("\r\n"))
			}
		}
	}
	return insertJSONMemberLossless(src, parent, key, raw)
}

// patchJSONMCPServerDeleteLossless surgically deletes mcpServers[targetKey] (and mcpServers
// itself when now empty and deleteEmptyMCPServers is true) without touching any unrelated bytes.
func patchJSONMCPServerDeleteLossless(src []byte, targetKey string, deleteEmptyMCPServers bool) ([]byte, error) {
	rootObj, err := scanRootJSONObjectSpan(src)
	if err != nil {
		return nil, err
	}
	sIdx := findJSONMemberIndex(rootObj, "mcpServers")
	if sIdx < 0 {
		return nil, errors.New("missing mcpServers")
	}
	serversObj, err := scanJSONObjectSpan(src, rootObj.members[sIdx].valStart)
	if err != nil {
		return nil, err
	}
	eIdx := findJSONMemberIndex(serversObj, targetKey)
	if eIdx < 0 {
		return nil, errors.New("missing target MCP server")
	}

	out := deleteJSONMemberLossless(src, serversObj, eIdx)
	if deleteEmptyMCPServers && len(serversObj.members) == 1 {
		rootObj2, err := scanRootJSONObjectSpan(out)
		if err != nil {
			return nil, err
		}
		sIdx2 := findJSONMemberIndex(rootObj2, "mcpServers")
		if sIdx2 >= 0 {
			out = deleteJSONMemberLossless(out, rootObj2, sIdx2)
		}
	}
	return out, nil
}
