package controller

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"

	toml "github.com/pelletier/go-toml/v2"
)

type tomlInlineField struct {
	keyPath  []string
	startOff int
	valStart int
	valEnd   int
	endOff   int
}

type tomlKV struct {
	keyPath      []string
	rawValue     string
	strVal       string
	hasStr       bool
	strSlice     []string
	hasSlice     bool
	hasInline    bool
	inlineFields []tomlInlineField
	inlineClose  int // byte offset of closing '}' for inline tables
	startOff     int
	valStart     int
	valEnd       int
	endOff       int
	lineNumber   int
}

type tomlSection struct {
	headerPath  []string
	isArray     bool
	headerLine  int
	headerStart int
	headerEnd   int
	sectionEnd  int
	entries     []tomlKV
}

type tomlDoc struct {
	raw      string
	sections []tomlSection
}

type tomlParser struct {
	src  string
	pos  int
	line int
}

// validateTOMLConforming parses raw with the strictly TOML 1.0 compliant go-toml/v2 parser.
// Error messages are sanitized so raw secret values from malformed lines are never echoed to the UI.
func validateTOMLConforming(raw string) (map[string]any, error) {
	if strings.TrimSpace(raw) == "" {
		return map[string]any{}, nil
	}
	var parsed map[string]any
	if err := toml.Unmarshal([]byte(raw), &parsed); err != nil {
		return nil, errors.New("invalid TOML syntax")
	}
	if parsed == nil {
		parsed = map[string]any{}
	}
	return parsed, nil
}

func parseTOMLDocument(src string) (*tomlDoc, error) {
	p := &tomlParser{src: src, pos: 0, line: 1}
	if strings.HasPrefix(src, "\xef\xbb\xbf") {
		p.pos = 3
	}

	doc := &tomlDoc{
		raw: src,
		sections: []tomlSection{
			{headerPath: nil, headerLine: 1, headerEnd: p.pos, sectionEnd: len(src)},
		},
	}

	curIdx := 0

	for p.pos < len(p.src) {
		p.skipHorizontalWS()
		if p.pos >= len(p.src) {
			break
		}
		ch := p.src[p.pos]
		if ch == '\r' || ch == '\n' {
			p.consumeNewline()
			continue
		}
		if ch == '#' {
			p.skipToEOL()
			continue
		}

		stmtStart := p.pos
		stmtLine := p.line

		if ch == '[' {
			isArray := false
			p.pos++
			if p.pos < len(p.src) && p.src[p.pos] == '[' {
				isArray = true
				p.pos++
			}
			keys, err := p.parseKeyPath()
			if err != nil {
				return nil, fmt.Errorf("invalid TOML table header at line %d", stmtLine)
			}
			p.skipHorizontalWS()
			if isArray {
				if p.pos+1 >= len(p.src) || p.src[p.pos] != ']' || p.src[p.pos+1] != ']' {
					return nil, fmt.Errorf("unclosed TOML table header at line %d", stmtLine)
				}
				p.pos += 2
			} else {
				if p.pos >= len(p.src) || p.src[p.pos] != ']' {
					return nil, fmt.Errorf("unclosed TOML table header at line %d", stmtLine)
				}
				p.pos++
			}
			if err := p.expectLineEnd(stmtLine); err != nil {
				return nil, err
			}
			headerEnd := p.pos
			doc.sections[curIdx].sectionEnd = stmtStart
			doc.sections = append(doc.sections, tomlSection{
				headerPath:  keys,
				isArray:     isArray,
				headerLine:  stmtLine,
				headerStart: stmtStart,
				headerEnd:   headerEnd,
				sectionEnd:  len(p.src),
			})
			curIdx = len(doc.sections) - 1
			continue
		}

		keys, err := p.parseKeyPath()
		if err != nil {
			return nil, fmt.Errorf("invalid TOML key at line %d", stmtLine)
		}
		p.skipHorizontalWS()
		if p.pos >= len(p.src) || p.src[p.pos] != '=' {
			return nil, fmt.Errorf("expected '=' at line %d", stmtLine)
		}
		p.pos++
		p.skipHorizontalWS()

		valStart := p.pos
		parsedVal, err := p.parseValue(stmtLine)
		if err != nil {
			return nil, err
		}
		valEnd := p.pos

		if err := p.expectLineEnd(stmtLine); err != nil {
			return nil, err
		}
		stmtEnd := p.pos

		kv := tomlKV{
			keyPath:      keys,
			rawValue:     strings.TrimSpace(p.src[valStart:valEnd]),
			strVal:       parsedVal.strVal,
			hasStr:       parsedVal.hasStr,
			strSlice:     parsedVal.strSlice,
			hasSlice:     parsedVal.hasSlice,
			hasInline:    parsedVal.hasInline,
			inlineFields: parsedVal.inlineFields,
			inlineClose:  parsedVal.inlineClose,
			startOff:     stmtStart,
			valStart:     valStart,
			valEnd:       valEnd,
			endOff:       stmtEnd,
			lineNumber:   stmtLine,
		}
		doc.sections[curIdx].entries = append(doc.sections[curIdx].entries, kv)
	}

	return doc, nil
}

type parsedTOMLValue struct {
	strVal       string
	hasStr       bool
	strSlice     []string
	hasSlice     bool
	hasInline    bool
	inlineFields []tomlInlineField
	inlineClose  int
}

func (p *tomlParser) skipHorizontalWS() {
	for p.pos < len(p.src) && (p.src[p.pos] == ' ' || p.src[p.pos] == '\t') {
		p.pos++
	}
}

func (p *tomlParser) skipWSAndComments() {
	for p.pos < len(p.src) {
		ch := p.src[p.pos]
		if ch == ' ' || ch == '\t' {
			p.pos++
		} else if ch == '\r' || ch == '\n' {
			p.consumeNewline()
		} else if ch == '#' {
			p.skipToEOL()
		} else {
			break
		}
	}
}

func (p *tomlParser) consumeNewline() {
	if p.pos < len(p.src) && p.src[p.pos] == '\r' {
		p.pos++
	}
	if p.pos < len(p.src) && p.src[p.pos] == '\n' {
		p.pos++
	}
	p.line++
}

func (p *tomlParser) skipToEOL() {
	for p.pos < len(p.src) && p.src[p.pos] != '\n' && p.src[p.pos] != '\r' {
		p.pos++
	}
	if p.pos < len(p.src) {
		p.consumeNewline()
	}
}

func (p *tomlParser) expectLineEnd(stmtLine int) error {
	p.skipHorizontalWS()
	if p.pos >= len(p.src) {
		return nil
	}
	ch := p.src[p.pos]
	if ch == '#' {
		p.skipToEOL()
		return nil
	}
	if ch == '\r' || ch == '\n' {
		p.consumeNewline()
		return nil
	}
	return fmt.Errorf("unexpected trailing token at line %d", stmtLine)
}

func (p *tomlParser) parseKeyPath() ([]string, error) {
	var keys []string
	for {
		p.skipHorizontalWS()
		key, err := p.parseSingleKey()
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
		p.skipHorizontalWS()
		if p.pos < len(p.src) && p.src[p.pos] == '.' {
			p.pos++
			continue
		}
		break
	}
	if len(keys) == 0 {
		return nil, errors.New("empty key")
	}
	return keys, nil
}

func (p *tomlParser) parseSingleKey() (string, error) {
	if p.pos >= len(p.src) {
		return "", errors.New("unexpected end of input")
	}
	switch p.src[p.pos] {
	case '"':
		return p.parseBasicString()
	case '\'':
		return p.parseLiteralString()
	default:
		start := p.pos
		for p.pos < len(p.src) {
			c := p.src[p.pos]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
				p.pos++
			} else {
				break
			}
		}
		if p.pos == start {
			return "", errors.New("invalid key character")
		}
		return p.src[start:p.pos], nil
	}
}

func (p *tomlParser) parseValue(stmtLine int) (parsedTOMLValue, error) {
	if p.pos >= len(p.src) {
		return parsedTOMLValue{}, fmt.Errorf("missing value at line %d", stmtLine)
	}
	switch p.src[p.pos] {
	case '"':
		if strings.HasPrefix(p.src[p.pos:], `"""`) {
			s, err := p.parseMultilineBasicString()
			return parsedTOMLValue{strVal: s, hasStr: true}, err
		}
		s, err := p.parseBasicString()
		return parsedTOMLValue{strVal: s, hasStr: true}, err
	case '\'':
		if strings.HasPrefix(p.src[p.pos:], `'''`) {
			s, err := p.parseMultilineLiteralString()
			return parsedTOMLValue{strVal: s, hasStr: true}, err
		}
		s, err := p.parseLiteralString()
		return parsedTOMLValue{strVal: s, hasStr: true}, err
	case '[':
		return p.parseArray(stmtLine)
	case '{':
		return p.parseInlineTable(stmtLine)
	default:
		return p.parseScalar(stmtLine)
	}
}

func (p *tomlParser) parseBasicString() (string, error) {
	startLine := p.line
	if p.pos >= len(p.src) || p.src[p.pos] != '"' {
		return "", fmt.Errorf("invalid string at line %d", startLine)
	}
	p.pos++
	var b strings.Builder
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		if c == '\r' || c == '\n' {
			return "", fmt.Errorf("unterminated string at line %d", startLine)
		}
		if c == '"' {
			p.pos++
			return b.String(), nil
		}
		if c == '\\' {
			p.pos++
			if err := p.parseEscape(&b, startLine); err != nil {
				return "", err
			}
			continue
		}
		b.WriteByte(c)
		p.pos++
	}
	return "", fmt.Errorf("unterminated string at line %d", startLine)
}

func (p *tomlParser) parseMultilineBasicString() (string, error) {
	startLine := p.line
	p.pos += 3
	if p.pos < len(p.src) && (p.src[p.pos] == '\r' || p.src[p.pos] == '\n') {
		p.consumeNewline()
	}
	var b strings.Builder
	for p.pos < len(p.src) {
		if strings.HasPrefix(p.src[p.pos:], `"""`) {
			quotes := 0
			for p.pos+quotes < len(p.src) && p.src[p.pos+quotes] == '"' {
				quotes++
			}
			if quotes <= 5 {
				for i := 0; i < quotes-3; i++ {
					b.WriteByte('"')
				}
				p.pos += quotes
				return b.String(), nil
			}
		}
		c := p.src[p.pos]
		if c == '\\' {
			p.pos++
			look := p.pos
			for look < len(p.src) && (p.src[look] == ' ' || p.src[look] == '\t') {
				look++
			}
			if look < len(p.src) && (p.src[look] == '\r' || p.src[look] == '\n') {
				p.pos = look
				for p.pos < len(p.src) && (p.src[p.pos] == ' ' || p.src[p.pos] == '\t' || p.src[p.pos] == '\r' || p.src[p.pos] == '\n') {
					if p.src[p.pos] == '\r' || p.src[p.pos] == '\n' {
						p.consumeNewline()
					} else {
						p.pos++
					}
				}
				continue
			}
			if err := p.parseEscape(&b, startLine); err != nil {
				return "", err
			}
			continue
		}
		if c == '\r' || c == '\n' {
			p.consumeNewline()
			b.WriteByte('\n')
			continue
		}
		b.WriteByte(c)
		p.pos++
	}
	return "", fmt.Errorf("unterminated multiline string starting at line %d", startLine)
}

func (p *tomlParser) parseEscape(b *strings.Builder, startLine int) error {
	if p.pos >= len(p.src) {
		return fmt.Errorf("unterminated escape at line %d", startLine)
	}
	esc := p.src[p.pos]
	p.pos++
	switch esc {
	case 'b':
		b.WriteByte('\b')
	case 't':
		b.WriteByte('\t')
	case 'n':
		b.WriteByte('\n')
	case 'f':
		b.WriteByte('\f')
	case 'r':
		b.WriteByte('\r')
	case '"':
		b.WriteByte('"')
	case '\\':
		b.WriteByte('\\')
	case 'u':
		if p.pos+4 > len(p.src) {
			return fmt.Errorf("invalid escape at line %d", startLine)
		}
		v, err := strconv.ParseUint(p.src[p.pos:p.pos+4], 16, 32)
		if err != nil {
			return fmt.Errorf("invalid escape at line %d", startLine)
		}
		b.WriteRune(rune(v))
		p.pos += 4
	case 'U':
		if p.pos+8 > len(p.src) {
			return fmt.Errorf("invalid escape at line %d", startLine)
		}
		v, err := strconv.ParseUint(p.src[p.pos:p.pos+8], 16, 32)
		if err != nil || v > unicode.MaxRune {
			return fmt.Errorf("invalid escape at line %d", startLine)
		}
		b.WriteRune(rune(v))
		p.pos += 8
	default:
		return fmt.Errorf("invalid escape at line %d", startLine)
	}
	return nil
}

func (p *tomlParser) parseLiteralString() (string, error) {
	startLine := p.line
	if p.pos >= len(p.src) || p.src[p.pos] != '\'' {
		return "", fmt.Errorf("invalid literal string at line %d", startLine)
	}
	p.pos++
	start := p.pos
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		if c == '\r' || c == '\n' {
			return "", fmt.Errorf("unterminated literal string at line %d", startLine)
		}
		if c == '\'' {
			s := p.src[start:p.pos]
			p.pos++
			return s, nil
		}
		p.pos++
	}
	return "", fmt.Errorf("unterminated literal string at line %d", startLine)
}

func (p *tomlParser) parseMultilineLiteralString() (string, error) {
	startLine := p.line
	p.pos += 3
	if p.pos < len(p.src) && (p.src[p.pos] == '\r' || p.src[p.pos] == '\n') {
		p.consumeNewline()
	}
	var b strings.Builder
	for p.pos < len(p.src) {
		if strings.HasPrefix(p.src[p.pos:], `'''`) {
			quotes := 0
			for p.pos+quotes < len(p.src) && p.src[p.pos+quotes] == '\'' {
				quotes++
			}
			if quotes <= 5 {
				for i := 0; i < quotes-3; i++ {
					b.WriteByte('\'')
				}
				p.pos += quotes
				return b.String(), nil
			}
		}
		if p.src[p.pos] == '\r' || p.src[p.pos] == '\n' {
			p.consumeNewline()
			b.WriteByte('\n')
			continue
		}
		b.WriteByte(p.src[p.pos])
		p.pos++
	}
	return "", fmt.Errorf("unterminated multiline literal string starting at line %d", startLine)
}

func (p *tomlParser) parseArray(stmtLine int) (parsedTOMLValue, error) {
	p.pos++
	allStrings := true
	var items []string
	for {
		p.skipWSAndComments()
		if p.pos >= len(p.src) {
			return parsedTOMLValue{}, fmt.Errorf("unclosed array starting at line %d", stmtLine)
		}
		if p.src[p.pos] == ']' {
			p.pos++
			return parsedTOMLValue{
				strSlice: items,
				hasSlice: allStrings,
			}, nil
		}
		elem, err := p.parseValue(p.line)
		if err != nil {
			return parsedTOMLValue{}, err
		}
		if elem.hasStr {
			items = append(items, elem.strVal)
		} else {
			allStrings = false
		}
		p.skipWSAndComments()
		if p.pos >= len(p.src) {
			return parsedTOMLValue{}, fmt.Errorf("unclosed array starting at line %d", stmtLine)
		}
		if p.src[p.pos] == ',' {
			p.pos++
			continue
		}
		if p.src[p.pos] == ']' {
			p.pos++
			return parsedTOMLValue{
				strSlice: items,
				hasSlice: allStrings,
			}, nil
		}
		return parsedTOMLValue{}, fmt.Errorf("invalid array syntax at line %d", p.line)
	}
}

func (p *tomlParser) parseInlineTable(stmtLine int) (parsedTOMLValue, error) {
	p.pos++ // consume '{'
	var fields []tomlInlineField
	for {
		p.skipHorizontalWS()
		if p.pos >= len(p.src) {
			return parsedTOMLValue{}, fmt.Errorf("unclosed inline table at line %d", stmtLine)
		}
		if p.src[p.pos] == '\r' || p.src[p.pos] == '\n' {
			return parsedTOMLValue{}, fmt.Errorf("invalid inline table at line %d", stmtLine)
		}
		if p.src[p.pos] == '}' {
			closeOff := p.pos
			p.pos++
			return parsedTOMLValue{
				hasInline:    true,
				inlineFields: fields,
				inlineClose:  closeOff,
			}, nil
		}
		fieldStart := p.pos
		keys, err := p.parseKeyPath()
		if err != nil {
			return parsedTOMLValue{}, fmt.Errorf("invalid key in inline table at line %d", stmtLine)
		}
		p.skipHorizontalWS()
		if p.pos >= len(p.src) || p.src[p.pos] != '=' {
			return parsedTOMLValue{}, fmt.Errorf("invalid inline table at line %d", stmtLine)
		}
		p.pos++
		p.skipHorizontalWS()
		valStart := p.pos
		if _, err := p.parseValue(stmtLine); err != nil {
			return parsedTOMLValue{}, err
		}
		valEnd := p.pos
		fields = append(fields, tomlInlineField{
			keyPath:  keys,
			startOff: fieldStart,
			valStart: valStart,
			valEnd:   valEnd,
			endOff:   valEnd,
		})
		p.skipHorizontalWS()
		if p.pos >= len(p.src) {
			return parsedTOMLValue{}, fmt.Errorf("unclosed inline table at line %d", stmtLine)
		}
		if p.src[p.pos] == ',' {
			p.pos++
			continue
		}
		if p.src[p.pos] == '}' {
			closeOff := p.pos
			p.pos++
			return parsedTOMLValue{
				hasInline:    true,
				inlineFields: fields,
				inlineClose:  closeOff,
			}, nil
		}
		return parsedTOMLValue{}, fmt.Errorf("invalid inline table syntax at line %d", stmtLine)
	}
}

func (p *tomlParser) parseScalar(stmtLine int) (parsedTOMLValue, error) {
	start := p.pos
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		if c == ',' || c == ']' || c == '}' || c == '#' || c == '\r' || c == '\n' {
			break
		}
		if c == ' ' || c == '\t' {
			if p.pos-start == 10 && isTOMLDatePrefix(p.src[start:p.pos]) && p.pos+1 < len(p.src) && p.src[p.pos+1] >= '0' && p.src[p.pos+1] <= '9' {
				p.pos++
				continue
			}
			break
		}
		p.pos++
	}
	tok := strings.TrimSpace(p.src[start:p.pos])
	if tok == "" {
		return parsedTOMLValue{}, fmt.Errorf("missing value at line %d", stmtLine)
	}
	if !isValidTOMLScalar(tok) {
		// Never echo raw token values into errors (may contain secrets/credentials).
		return parsedTOMLValue{}, fmt.Errorf("invalid TOML value at line %d", stmtLine)
	}
	return parsedTOMLValue{}, nil
}

func isTOMLDatePrefix(s string) bool {
	if len(s) != 10 {
		return false
	}
	return s[4] == '-' && s[7] == '-' &&
		isDigits(s[0:4]) && isDigits(s[5:7]) && isDigits(s[8:10])
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isValidTOMLScalar(tok string) bool {
	switch tok {
	case "true", "false", "inf", "+inf", "-inf", "nan", "+nan", "-nan":
		return true
	}
	if strings.HasPrefix(tok, "0x") || strings.HasPrefix(tok, "0o") || strings.HasPrefix(tok, "0b") {
		clean := strings.ReplaceAll(tok[2:], "_", "")
		if clean == "" {
			return false
		}
		base := 16
		if tok[1] == 'o' {
			base = 8
		} else if tok[1] == 'b' {
			base = 2
		}
		_, err := strconv.ParseUint(clean, base, 64)
		return err == nil
	}
	cleanNum := strings.ReplaceAll(tok, "_", "")
	if _, err := strconv.ParseInt(cleanNum, 10, 64); err == nil {
		return true
	}
	if _, err := strconv.ParseFloat(cleanNum, 64); err == nil {
		return true
	}
	if len(tok) >= 10 && isTOMLDatePrefix(tok[:10]) {
		return true
	}
	if len(tok) >= 8 && tok[2] == ':' && tok[5] == ':' && isDigits(tok[0:2]) && isDigits(tok[3:5]) && isDigits(tok[6:8]) {
		return true
	}
	return false
}

type matchedMCPServer struct {
	key     string
	command string
	args    []string
}

type mcpServersMatchResult struct {
	matches []matchedMCPServer
	invalid string // non-empty when the mcpServers / mcp_servers table shape itself is invalid
}

func isCanonicalChromeDevToolsKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	return lower == "chrome-devtools" || lower == "chrome_devtools"
}

func inspectMCPServersMap(servers map[string]any) mcpServersMatchResult {
	keys := make([]string, 0, len(servers))
	for k := range servers {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var res mcpServersMatchResult
	for _, k := range keys {
		rawEntry := servers[k]
		m, ok := rawEntry.(map[string]any)
		if !ok {
			if isCanonicalChromeDevToolsKey(k) {
				res.invalid = "a chrome-devtools entry that is not a table/object"
				return res
			}
			continue
		}
		cmd, cmdOK := m["command"].(string)
		args, argsOK := extractStringSliceStrict(m["args"])
		inv := invUnrelated
		if cmdOK && argsOK {
			inv = classifyChromeDevToolsInvocation(cmd, args)
		}
		if isCanonicalChromeDevToolsKey(k) {
			if !cmdOK || !argsOK || inv != invExact {
				res.invalid = fmt.Sprintf("an existing %s entry that runs a different or ambiguous command", k)
				return res
			}
			res.matches = append(res.matches, matchedMCPServer{
				key:     k,
				command: cmd,
				args:    args,
			})
			continue
		}
		switch inv {
		case invExact:
			res.matches = append(res.matches, matchedMCPServer{
				key:     k,
				command: cmd,
				args:    args,
			})
		case invAmbiguous:
			res.invalid = "an ambiguous chrome-devtools-mcp runner configuration"
			return res
		}
	}
	return res
}

type byteReplacement struct {
	start int
	end   int
	text  string
}

func upsertCodexTOML(existing string, browserURL string, expectedAddr string, displayPath string) (string, error) {
	newline := "\n"
	if strings.Contains(existing, "\r\n") {
		newline = "\r\n"
	}

	argsValue := fmt.Sprintf(`["-y", "chrome-devtools-mcp@latest", "--browserUrl", %q]`, browserURL)
	cmdValue := `"npx"`
	cmdLine := `command = ` + cmdValue
	argsLine := `args = ` + argsValue

	if strings.TrimSpace(existing) == "" {
		out := fmt.Sprintf("[mcp_servers.chrome_devtools]%s%s%s%s%s", newline, cmdLine, newline, argsLine, newline)
		if err := verifyCodexTOMLOutput(out, expectedAddr); err != nil {
			return "", err
		}
		return out, nil
	}

	// 1. Strictly validate existing TOML using conforming TOML 1.0 parser first.
	parsedMap, err := validateTOMLConforming(existing)
	if err != nil {
		return "", fmt.Errorf("%s has invalid TOML syntax. Fix the file first or use Copy config.", displayPath)
	}

	// 2. Inspect mcp_servers from the conforming AST.
	var matchRes mcpServersMatchResult
	if rawServers, exists := parsedMap["mcp_servers"]; exists {
		serversMap, ok := rawServers.(map[string]any)
		if !ok {
			return "", fmt.Errorf("%s has an invalid mcp_servers section. Fix it first or use Copy config.", displayPath)
		}
		matchRes = inspectMCPServersMap(serversMap)
		if matchRes.invalid != "" {
			return "", fmt.Errorf("%s has %s. Update it manually or use Copy config.", displayPath, matchRes.invalid)
		}
		if len(matchRes.matches) > 1 {
			return "", fmt.Errorf("%s has multiple chrome-devtools MCP entries. Remove the extra entry manually or use Copy config.", displayPath)
		}
	}

	// 3. Parse source byte spans for lossless surgical editing.
	doc, err := parseTOMLDocument(existing)
	if err != nil {
		return "", fmt.Errorf("%s has TOML syntax that cannot be edited automatically. Use Copy config instead.", displayPath)
	}

	// Refuse if mcp_servers is defined as a root-level inline table (TOML forbids appending [mcp_servers.*]
	// and forbids redefining inline tables).
	for _, kv := range doc.sections[0].entries {
		if len(kv.keyPath) == 1 && kv.keyPath[0] == "mcp_servers" && kv.hasInline {
			return "", fmt.Errorf("%s defines mcp_servers as an inline table that cannot be merged safely. Update it manually or use Copy config.", displayPath)
		}
	}

	var updated string
	if len(matchRes.matches) == 1 {
		targetKey := matchRes.matches[0].key
		// Locate the exact editable representation of mcp_servers.<targetKey> in doc.
		var (
			matchedTableIdx = -1
			matchedInlineKV *tomlKV
			hasUnsupported  = false
		)
		for i := range doc.sections {
			sec := &doc.sections[i]
			if len(sec.headerPath) == 2 && sec.headerPath[0] == "mcp_servers" && sec.headerPath[1] == targetKey {
				if sec.isArray || matchedTableIdx >= 0 {
					hasUnsupported = true
				}
				matchedTableIdx = i
				continue
			}
			// Check for subtables like [mcp_servers.chrome_devtools.env] or dotted keys in root/mcp_servers.
			for j := range sec.entries {
				kv := &sec.entries[j]
				full := append(append([]string(nil), sec.headerPath...), kv.keyPath...)
				if len(full) == 2 && full[0] == "mcp_servers" && full[1] == targetKey {
					if kv.hasInline && len(sec.headerPath) == 1 && sec.headerPath[0] == "mcp_servers" && matchedInlineKV == nil {
						matchedInlineKV = kv
					} else {
						hasUnsupported = true
					}
				} else if len(full) >= 3 && full[0] == "mcp_servers" && full[1] == targetKey &&
					(len(sec.headerPath) < 2) {
					// Dotted-key definition like `mcp_servers.chrome_devtools.command = "npx"` or
					// `[mcp_servers]\nchrome_devtools.command = "npx"`.
					hasUnsupported = true
				}
			}
		}

		if hasUnsupported || (matchedTableIdx >= 0 && matchedInlineKV != nil) {
			return "", fmt.Errorf("%s defines %s in a TOML layout that cannot be merged automatically. Update it manually or use Copy config.", displayPath, targetKey)
		}

		switch {
		case matchedTableIdx >= 0:
			sec := doc.sections[matchedTableIdx]
			var reps []byteReplacement
			hasCmd := false
			hasArgs := false
			insertPos := sec.headerEnd

			for _, kv := range sec.entries {
				if kv.endOff > insertPos {
					insertPos = kv.endOff
				}
				if len(kv.keyPath) == 1 && kv.keyPath[0] == "command" {
					hasCmd = true
					reps = append(reps, byteReplacement{start: kv.valStart, end: kv.valEnd, text: cmdValue})
				} else if len(kv.keyPath) == 1 && kv.keyPath[0] == "args" {
					hasArgs = true
					reps = append(reps, byteReplacement{start: kv.valStart, end: kv.valEnd, text: argsValue})
				} else if len(kv.keyPath) > 1 && (kv.keyPath[0] == "command" || kv.keyPath[0] == "args") {
					return "", fmt.Errorf("%s defines %s with dotted subkeys that cannot be merged safely. Use Copy config instead.", displayPath, targetKey)
				}
			}

			var missing strings.Builder
			if !hasCmd {
				missing.WriteString(cmdLine)
				missing.WriteString(newline)
			}
			if !hasArgs {
				missing.WriteString(argsLine)
				missing.WriteString(newline)
			}
			if missing.Len() > 0 {
				prefix := ""
				if insertPos > 0 && insertPos <= len(existing) && existing[insertPos-1] != '\n' {
					prefix = newline
				}
				reps = append(reps, byteReplacement{start: insertPos, end: insertPos, text: prefix + missing.String()})
			}
			updated = applyByteReplacements(existing, reps)

		case matchedInlineKV != nil:
			// Surgically update ONLY command and args inside the inline table, preserving EVERY sibling key!
			var reps []byteReplacement
			hasCmd := false
			hasArgs := false
			for _, f := range matchedInlineKV.inlineFields {
				if len(f.keyPath) == 1 && f.keyPath[0] == "command" {
					hasCmd = true
					reps = append(reps, byteReplacement{start: f.valStart, end: f.valEnd, text: cmdValue})
				} else if len(f.keyPath) == 1 && f.keyPath[0] == "args" {
					hasArgs = true
					reps = append(reps, byteReplacement{start: f.valStart, end: f.valEnd, text: argsValue})
				} else if len(f.keyPath) > 1 && (f.keyPath[0] == "command" || f.keyPath[0] == "args") {
					return "", fmt.Errorf("%s defines %s with nested dotted keys that cannot be merged safely. Use Copy config instead.", displayPath, targetKey)
				}
			}
			if !hasCmd || !hasArgs {
				var additions []string
				if !hasCmd {
					additions = append(additions, cmdLine)
				}
				if !hasArgs {
					additions = append(additions, argsLine)
				}
				sep := ""
				if len(matchedInlineKV.inlineFields) > 0 {
					sep = ", "
				}
				insPos := matchedInlineKV.inlineClose
				for insPos > matchedInlineKV.startOff && (existing[insPos-1] == ' ' || existing[insPos-1] == '\t') {
					insPos--
				}
				reps = append(reps, byteReplacement{
					start: insPos,
					end:   insPos,
					text:  sep + strings.Join(additions, ", "),
				})
			}
			updated = applyByteReplacements(existing, reps)

		default:
			return "", fmt.Errorf("%s defines %s in a TOML layout that cannot be merged automatically. Update it manually or use Copy config.", displayPath, targetKey)
		}
	} else {
		// No existing chrome-devtools server -> check that appending [mcp_servers.chrome_devtools]
		// will not conflict with any dotted-key root definition of mcp_servers.
		for _, kv := range doc.sections[0].entries {
			if len(kv.keyPath) >= 1 && kv.keyPath[0] == "mcp_servers" {
				return "", fmt.Errorf("%s defines mcp_servers using dotted keys that cannot be merged safely. Update it manually or use Copy config.", displayPath)
			}
		}
		var b strings.Builder
		b.WriteString(existing)
		if !strings.HasSuffix(existing, "\n") {
			b.WriteString(newline)
		}
		if !strings.HasSuffix(existing, "\n\n") && !strings.HasSuffix(existing, "\r\n\r\n") {
			b.WriteString(newline)
		}
		b.WriteString("[mcp_servers.chrome_devtools]")
		b.WriteString(newline)
		b.WriteString(cmdLine)
		b.WriteString(newline)
		b.WriteString(argsLine)
		b.WriteString(newline)
		updated = b.String()
	}

	// 4. Strictly verify generated output with conforming TOML 1.0 parser before ever writing to disk!
	if err := verifyCodexTOMLOutput(updated, expectedAddr); err != nil {
		return "", fmt.Errorf("refused to write %s because the merged TOML could not be verified safely. Use Copy config instead.", displayPath)
	}
	return updated, nil
}

func verifyCodexTOMLOutput(updated string, expectedAddr string) error {
	verified, err := validateTOMLConforming(updated)
	if err != nil {
		return err
	}
	rawServers, ok := verified["mcp_servers"].(map[string]any)
	if !ok {
		return errors.New("missing mcp_servers table after update")
	}
	matchRes := inspectMCPServersMap(rawServers)
	if matchRes.invalid != "" || len(matchRes.matches) != 1 {
		return errors.New("unexpected chrome-devtools match count after update")
	}
	m := matchRes.matches[0]
	vParsed := parseChromeDevToolsInvocation(m.command, m.args)
	vURLs, vMissing := extractBrowserURLsFromArgs(vParsed.childArgs)
	if vParsed.kind != invExact || vParsed.missingNpmDoubleDash || vMissing || len(vURLs) != 1 || !browserURLMatchesAddr(vURLs[0], expectedAddr) {
		return errors.New("updated chrome-devtools config did not verify against expected proxy address")
	}
	return nil
}

func applyByteReplacements(src string, reps []byteReplacement) string {
	if len(reps) == 0 {
		return src
	}
	// All offsets refer to the original document. Adjacent table and subtable
	// deletions may own the same blank line. Consume that overlap only once.
	sort.SliceStable(reps, func(i, j int) bool {
		if reps[i].start != reps[j].start {
			return reps[i].start < reps[j].start
		}
		return reps[i].end < reps[j].end
	})
	var out strings.Builder
	pos := 0
	for _, r := range reps {
		if r.start < 0 || r.end < r.start || r.end > len(src) || (r.start < pos && r.text != "") {
			return src // Invalid edits fail the caller's output verification.
		}
		if r.start >= pos {
			out.WriteString(src[pos:r.start])
		}
		out.WriteString(r.text)
		pos = max(pos, r.end)
	}
	out.WriteString(src[pos:])
	return out.String()
}

func formatTOMLBasicString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\b':
			b.WriteString(`\b`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\f':
			b.WriteString(`\f`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, `\u%04X`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func formatTOMLStringArray(items []string) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, item := range items {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(formatTOMLBasicString(item))
	}
	b.WriteByte(']')
	return b.String()
}

func isValidTOMLValueSnippet(rawVal string) bool {
	trimmed := strings.TrimSpace(rawVal)
	if trimmed == "" {
		return false
	}
	_, err := validateTOMLConforming("v = " + trimmed + "\n")
	return err == nil
}

func isValidTOMLInlineFieldValue(fieldName, rawVal string) bool {
	trimmed := strings.TrimSpace(rawVal)
	if trimmed == "" {
		return false
	}
	_, err := validateTOMLConforming("t = { " + fieldName + " = " + trimmed + " }\n")
	return err == nil
}

func extractTOMLRawCommandAndArgs(src string, targetKey string) (rawCmd string, rawArgs string, argsStart int) {
	doc, err := parseTOMLDocument(src)
	if err != nil {
		return "", "", 0
	}
	for i := range doc.sections {
		sec := &doc.sections[i]
		if len(sec.headerPath) == 2 && sec.headerPath[0] == "mcp_servers" && sec.headerPath[1] == targetKey && !sec.isArray {
			for _, kv := range sec.entries {
				if len(kv.keyPath) == 1 && kv.keyPath[0] == "command" {
					rawCmd = src[kv.valStart:kv.valEnd]
				} else if len(kv.keyPath) == 1 && kv.keyPath[0] == "args" {
					argsStart = kv.valStart
					rawArgs = src[argsStart:kv.valEnd]
				}
			}
			return rawCmd, rawArgs, argsStart
		}
		if len(sec.headerPath) == 1 && sec.headerPath[0] == "mcp_servers" && !sec.isArray {
			for _, kv := range sec.entries {
				if len(kv.keyPath) == 1 && kv.keyPath[0] == targetKey && kv.hasInline {
					for _, f := range kv.inlineFields {
						if len(f.keyPath) == 1 && f.keyPath[0] == "command" {
							rawCmd = src[f.valStart:f.valEnd]
						} else if len(f.keyPath) == 1 && f.keyPath[0] == "args" {
							argsStart = f.valStart
							rawArgs = src[argsStart:f.valEnd]
						}
					}
					return rawCmd, rawArgs, argsStart
				}
			}
		}
	}
	return "", "", 0
}

// computeTOMLSectionDeleteRange computes the exact byte range to delete for a single TOML
// table section WITHOUT swallowing leading comments that belong to the following section and
// WITHOUT modifying any bytes outside the local deletion boundary.
func computeTOMLSectionDeleteRange(src string, sec tomlSection, newline string) byteReplacement {
	delStart := sec.headerStart
	ownEnd := sec.headerEnd
	for _, kv := range sec.entries {
		if kv.endOff > ownEnd {
			ownEnd = kv.endOff
		}
	}
	delEnd := ownEnd

	// Only consume blank lines between ownEnd and sec.sectionEnd when there are NO comments there;
	// if comments exist before the next table header, keep every comment intact and trim at most
	// a single redundant blank line right after ownEnd!
	gap := src[ownEnd:sec.sectionEnd]
	if strings.TrimSpace(gap) == "" {
		if sec.sectionEnd == len(src) {
			// Deleting the final section in the file: consume any trailing whitespace and also
			// trim one preceding blank separator line so the previous section ends cleanly.
			delEnd = sec.sectionEnd
			if delStart >= len(newline)*2 && src[delStart-len(newline)*2:delStart] == newline+newline {
				delStart -= len(newline)
			} else if delStart >= len(newline) && src[delStart-len(newline):delStart] == newline && strings.TrimSpace(src[:delStart]) == "" {
				delStart = 0
			}
		} else {
			// Followed immediately by another table header with only blank lines in between:
			// keep the preceding blank line separator before the next section, delete up to sec.sectionEnd.
			delEnd = sec.sectionEnd
		}
	} else {
		// Comments exist in src[ownEnd:sec.sectionEnd] (belonging to the following section!).
		// Preserve them verbatim; trim at most one blank line immediately after ownEnd if the
		// prefix before delStart already ends with a blank line or is the start of the file.
		if strings.HasPrefix(gap, newline) &&
			(delStart == 0 || (delStart >= len(newline)*2 && src[delStart-len(newline)*2:delStart] == newline+newline)) {
			delEnd += len(newline)
		}
	}

	return byteReplacement{start: delStart, end: delEnd, text: ""}
}

func deleteTOMLInlineFields(src string, fields []tomlInlineField, removeIdx map[int]bool, replacements map[int]string) []byteReplacement {
	var reps []byteReplacement
	kept := make([]int, 0, len(fields))
	for i := range fields {
		if !removeIdx[i] {
			kept = append(kept, i)
		}
	}
	if len(kept) == 0 {
		if len(fields) > 0 {
			reps = append(reps, byteReplacement{
				start: fields[0].startOff,
				end:   fields[len(fields)-1].endOff,
				text:  "",
			})
		}
		return reps
	}

	// Build exact non-overlapping byte replacements:
	// - Leading removed fields (before kept[0]): remove from fields[0].startOff to fields[kept[0]].startOff.
	// - Trailing removed fields (after kept[last]): remove from fields[kept[last]].endOff to fields[last].endOff.
	// - Middle removed fields between kept[k] and kept[k+1]: remove from fields[kept[k]].endOff to fields[kept[k+1]].startOff, replacing with ", ".
	firstKept := kept[0]
	if firstKept > 0 {
		reps = append(reps, byteReplacement{
			start: fields[0].startOff,
			end:   fields[firstKept].startOff,
			text:  "",
		})
	}
	lastKept := kept[len(kept)-1]
	if lastKept < len(fields)-1 {
		reps = append(reps, byteReplacement{
			start: fields[lastKept].endOff,
			end:   fields[len(fields)-1].endOff,
			text:  "",
		})
	}
	for k := 0; k+1 < len(kept); k++ {
		if kept[k+1] > kept[k]+1 {
			reps = append(reps, byteReplacement{
				start: fields[kept[k]].endOff,
				end:   fields[kept[k+1]].startOff,
				text:  ", ",
			})
		}
	}
	for _, idx := range kept {
		if val, ok := replacements[idx]; ok {
			reps = append(reps, byteReplacement{
				start: fields[idx].valStart,
				end:   fields[idx].valEnd,
				text:  val,
			})
		}
	}
	return reps
}

func restoreCodexTOML(
	existing string,
	expectedAddr string,
	managedAddrs []string,
	displayPath string,
	prior *toolRestoreEntry,
) (string, bool, bool, error) {
	if strings.TrimSpace(existing) == "" {
		return "", false, false, errConfigNoOp
	}

	newline := "\n"
	if strings.Contains(existing, "\r\n") {
		newline = "\r\n"
	}

	parsedMap, err := validateTOMLConforming(existing)
	if err != nil {
		return "", false, false, fmt.Errorf("%s has invalid TOML syntax. Fix it first before disconnecting.", displayPath)
	}

	rawServers, exists := parsedMap["mcp_servers"]
	if !exists {
		return "", false, false, errConfigNoOp
	}
	serversMap, ok := rawServers.(map[string]any)
	if !ok {
		return "", false, false, fmt.Errorf("%s has an invalid mcp_servers section. Fix it first before disconnecting.", displayPath)
	}

	matchRes := inspectMCPServersMap(serversMap)
	if matchRes.invalid != "" {
		return "", false, false, fmt.Errorf("%s has %s. Update it manually so no settings are lost.", displayPath, matchRes.invalid)
	}
	if len(matchRes.matches) == 0 {
		return "", false, false, errConfigNoOp
	}
	if len(matchRes.matches) > 1 {
		return "", false, false, fmt.Errorf("%s has multiple chrome-devtools MCP entries. Update it manually so no settings are lost.", displayPath)
	}

	m := matchRes.matches[0]
	matchedAddr, pointsToManaged := matchEntryAgainstManagedAddrs(m.command, m.args, expectedAddr, managedAddrs)
	if !pointsToManaged {
		return "", false, false, errConfigNoOp
	}

	// Enforce explicit ownership verification before deleting or mutating custom aliases
	// or entries not provably created/managed by BrowserLeash.
	if err := verifyEntryDisconnectOwnership(m, matchedAddr, displayPath, prior); err != nil {
		return "", false, false, err
	}

	doc, err := parseTOMLDocument(existing)
	if err != nil {
		return "", false, false, fmt.Errorf("%s has TOML syntax that cannot be edited automatically. Update it manually so no settings are lost.", displayPath)
	}

	targetKey := m.key
	var (
		matchedTableIdx = -1
		matchedInlineKV *tomlKV
		subtableIdxs    []int
		hasUnsupported  = false
	)
	for i := range doc.sections {
		sec := &doc.sections[i]
		if len(sec.headerPath) == 2 && sec.headerPath[0] == "mcp_servers" && sec.headerPath[1] == targetKey {
			if sec.isArray || matchedTableIdx >= 0 {
				hasUnsupported = true
			}
			matchedTableIdx = i
			continue
		}
		if len(sec.headerPath) >= 3 && sec.headerPath[0] == "mcp_servers" && sec.headerPath[1] == targetKey {
			subtableIdxs = append(subtableIdxs, i)
			continue
		}
		for j := range sec.entries {
			kv := &sec.entries[j]
			full := append(append([]string(nil), sec.headerPath...), kv.keyPath...)
			if len(full) == 2 && full[0] == "mcp_servers" && full[1] == targetKey {
				if kv.hasInline && len(sec.headerPath) == 1 && sec.headerPath[0] == "mcp_servers" && matchedInlineKV == nil {
					matchedInlineKV = kv
				} else {
					hasUnsupported = true
				}
			} else if len(full) >= 3 && full[0] == "mcp_servers" && full[1] == targetKey && len(sec.headerPath) < 2 {
				hasUnsupported = true
			}
		}
	}

	if hasUnsupported || (matchedTableIdx >= 0 && matchedInlineKV != nil) || (matchedTableIdx < 0 && matchedInlineKV == nil) {
		return "", false, false, fmt.Errorf("%s defines %s in a TOML layout that cannot be restored automatically. Update it manually so no settings are lost.", displayPath, targetKey)
	}

	allBlockedAddrs := collectUniqueAddrs(expectedAddr, managedAddrs)
	restoredPrevious := false
	removedEntry := false
	var reps []byteReplacement

	if prior != nil && prior.hasPriorEntry() && prior.Format == "toml" {
		restoredPrevious = true
		cmdVal := formatTOMLBasicString(prior.PriorTOMLCommand)
		argsVal := formatTOMLStringArray(prior.PriorTOMLArgs)

		// For standard tables, preserve exact original TOML value bytes (including multiline formatting
		// and comments inside arrays) when valid, and replace ONLY [kv.valStart : kv.valEnd] so
		// inline `# comments` after values and quoted table headers stay 100% intact.
		tableCmdVal := cmdVal
		if prior.PriorTOMLRawCommand != "" && isValidTOMLValueSnippet(prior.PriorTOMLRawCommand) {
			tableCmdVal = prior.PriorTOMLRawCommand
		}
		tableArgsVal := argsVal
		if prior.PriorTOMLRawArgs != "" && isValidTOMLValueSnippet(prior.PriorTOMLRawArgs) {
			tableArgsVal = prior.PriorTOMLRawArgs
		}

		// For inline tables, reuse raw value bytes whenever valid inside a TOML inline table
		// (preserving multiline args arrays with embedded `# comments`!).
		inlineCmdVal := cmdVal
		if prior.PriorTOMLRawCommand != "" && isValidTOMLInlineFieldValue("command", prior.PriorTOMLRawCommand) {
			inlineCmdVal = prior.PriorTOMLRawCommand
		}
		inlineArgsVal := argsVal
		if prior.PriorTOMLRawArgs != "" && isValidTOMLInlineFieldValue("args", prior.PriorTOMLRawArgs) {
			inlineArgsVal = prior.PriorTOMLRawArgs
		}

		wantCmd := prior.PriorTOMLHasCommand || prior.PriorTOMLCommand != ""
		wantArgs := prior.PriorTOMLHasArgs || len(prior.PriorTOMLArgs) > 0

		switch {
		case matchedTableIdx >= 0:
			sec := doc.sections[matchedTableIdx]
			hasCmd := false
			hasArgs := false
			insertPos := sec.headerEnd
			for _, kv := range sec.entries {
				if kv.endOff > insertPos {
					insertPos = kv.endOff
				}
				if len(kv.keyPath) == 1 && kv.keyPath[0] == "command" {
					hasCmd = true
					if wantCmd {
						reps = append(reps, byteReplacement{start: kv.valStart, end: kv.valEnd, text: tableCmdVal})
					} else {
						reps = append(reps, byteReplacement{start: kv.startOff, end: kv.endOff, text: ""})
					}
				} else if len(kv.keyPath) == 1 && kv.keyPath[0] == "args" {
					hasArgs = true
					if wantArgs {
						reps = append(reps, byteReplacement{start: kv.valStart, end: kv.valEnd, text: tableArgsVal})
					} else {
						reps = append(reps, byteReplacement{start: kv.startOff, end: kv.endOff, text: ""})
					}
				}
			}
			var missing strings.Builder
			if !hasCmd && wantCmd {
				missing.WriteString("command = " + tableCmdVal + newline)
			}
			if !hasArgs && wantArgs {
				missing.WriteString("args = " + tableArgsVal + newline)
			}
			if missing.Len() > 0 {
				prefix := ""
				if insertPos > 0 && insertPos <= len(existing) && existing[insertPos-1] != '\n' {
					prefix = newline
				}
				reps = append(reps, byteReplacement{start: insertPos, end: insertPos, text: prefix + missing.String()})
			}

		case matchedInlineKV != nil:
			removeIdx := make(map[int]bool)
			replacements := make(map[int]string)
			hasCmd := false
			hasArgs := false
			for i, f := range matchedInlineKV.inlineFields {
				if len(f.keyPath) == 1 && f.keyPath[0] == "command" {
					hasCmd = true
					if wantCmd {
						replacements[i] = inlineCmdVal
					} else {
						removeIdx[i] = true
					}
				} else if len(f.keyPath) == 1 && f.keyPath[0] == "args" {
					hasArgs = true
					if wantArgs {
						replacements[i] = inlineArgsVal
					} else {
						removeIdx[i] = true
					}
				}
			}
			reps = deleteTOMLInlineFields(existing, matchedInlineKV.inlineFields, removeIdx, replacements)
			var additions []string
			if !hasCmd && wantCmd {
				additions = append(additions, "command = "+inlineCmdVal)
			}
			if !hasArgs && wantArgs {
				additions = append(additions, "args = "+inlineArgsVal)
			}
			if len(additions) > 0 {
				sep := ""
				if len(matchedInlineKV.inlineFields) > len(removeIdx) {
					sep = ", "
				}
				insPos := matchedInlineKV.inlineClose
				for insPos > matchedInlineKV.startOff && (existing[insPos-1] == ' ' || existing[insPos-1] == '\t') {
					insPos--
				}
				reps = append(reps, byteReplacement{
					start: insPos,
					end:   insPos,
					text:  sep + strings.Join(additions, ", "),
				})
			}
		}
	} else {
		// Generated tables contain exactly command and args. Additional
		// fields, subtables and comments in the deletion span belong to
		// the user. Leave the entire file intact for manual reconciliation.
		entry, ok := serversMap[m.key].(map[string]any)
		if !ok || len(entry) != 2 || len(subtableIdxs) != 0 {
			return "", false, false, fmt.Errorf("%s contains additional settings in %s. Move them before disconnecting to avoid losing edits.", displayPath, m.key)
		}
		var deletion byteReplacement
		if matchedTableIdx >= 0 {
			deletion = computeTOMLSectionDeleteRange(existing, doc.sections[matchedTableIdx], newline)
		} else {
			deletion = byteReplacement{start: matchedInlineKV.startOff, end: matchedInlineKV.endOff}
		}
		removedEntry = true
		reps = []byteReplacement{deletion}
	}

	// A managed command and its four generated arguments contain no '#'.
	// Check only the live spans we would overwrite, including multiline
	// arrays and fields added to an existing inline table. Comments outside
	// these spans and comments in the saved baseline remain untouched.
	for _, rep := range reps {
		if strings.Contains(existing[rep.start:rep.end], "#") {
			return "", false, false, fmt.Errorf("%s contains comments in %s. Move them outside the edited fields before disconnecting to avoid losing edits.", displayPath, m.key)
		}
	}
	updated := applyByteReplacements(existing, reps)
	if removedEntry && strings.TrimSpace(updated) == "" {
		updated = ""
	}

	if removedEntry {
		for _, addr := range allBlockedAddrs {
			verifiedSt := inspectTOMLToolConfig(ToolStatus{ConfigPath: displayPath}, updated, addr)
			if verifiedSt.State == ToolStateConfigured || verifiedSt.State == ToolStateInvalidConfig {
				return "", false, false, fmt.Errorf("refused to write %s because the restored TOML could not be verified safely. Update it manually instead.", displayPath)
			}
		}
	} else if !prior.matchesBaseline([]byte(updated)) {
		return "", false, false, fmt.Errorf("could not verify the original TOML entry in %s", displayPath)
	}
	return updated, restoredPrevious, removedEntry, nil
}
