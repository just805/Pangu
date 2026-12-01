package reverse

// 静态 triage 的深度解析辅助（v0.1.36）：PE 签名证书、ZIP 内 APK/JAR 的二进制
// AndroidManifest 与签名、Mach-O 与 WebAssembly 的基础画像。
// 约束不变：只做确定性解析，绝不执行样本，也不联网（证书只做本地字段提取）。

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"debug/macho"
	"debug/pe"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// ───────────────────────── PE 代码签名 ─────────────────────────

// peSignatureInfo 读取 WIN_CERTIFICATE → PKCS#7 证书，提取签名者/有效期/自签标记。
// secOff 是安全目录的 VirtualAddress（PE 规范里它对安全目录是文件偏移）。
func peSignatureInfo(data []byte, secOff, secSize uint32) *Signature {
	off := int(secOff)
	if off <= 0 || off+8 > len(data) {
		return nil
	}
	length := int(binary.LittleEndian.Uint32(data[off:]))
	// wRevision / wCertificateType 在 off+4/off+6；这里只接受 PKCS#7（0x0002）。
	if length < 8 || off+length > len(data) {
		return nil
	}
	if binary.LittleEndian.Uint16(data[off+6:]) != 0x0002 {
		return nil
	}
	return parsePKCS7Certs(data[off+8 : off+length])
}

// parsePKCS7Certs 从 PKCS#7 SignedData 里取出证书链摘要：定位叶子证书（真正的
// 签名者），再沿 issuer 向上补链，最多 3 环。只解析字段，不做签名/信任链校验。
func parsePKCS7Certs(blob []byte) *Signature {
	var ci struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,tag:0,optional"`
	}
	if _, err := asn1.Unmarshal(blob, &ci); err != nil {
		return nil
	}
	// 1.2.840.113549.1.7.2 = signedData
	if !ci.ContentType.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}) {
		return nil
	}
	var sd struct {
		Version          int
		DigestAlgorithms asn1.RawValue
		EncapContent     asn1.RawValue
		Certificates     asn1.RawValue `asn1:"optional,tag:0"`
		SignerInfos      asn1.RawValue
	}
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil
	}
	certs := make([]*x509.Certificate, 0, 4)
	rest := sd.Certificates.Bytes
	for len(rest) > 0 && len(certs) < 20 {
		var rv asn1.RawValue
		var err error
		rest, err = asn1.Unmarshal(rest, &rv)
		if err != nil {
			break
		}
		if c, err := x509.ParseCertificate(rv.FullBytes); err == nil {
			certs = append(certs, c)
		}
	}
	if len(certs) == 0 {
		return nil
	}
	// 叶子 = 「没有给集合内其他证书当签发者」的那张；SET 的顺序不可靠。
	leaf := certs[0]
	for _, c := range certs {
		issuerOfOther := false
		for _, o := range certs {
			if o != c && bytes.Equal(o.RawIssuer, c.RawSubject) {
				issuerOfOther = true
				break
			}
		}
		if !issuerOfOther {
			leaf = c
			break
		}
	}
	leafSum := sha256.Sum256(leaf.Raw)
	sig := &Signature{SelfSigned: bytes.Equal(leaf.RawIssuer, leaf.RawSubject), SHA256: hex.EncodeToString(leafSum[:])}
	if time.Now().After(leaf.NotAfter) {
		sig.Expired = true
	}
	seen := map[string]bool{}
	for cur := leaf; cur != nil && len(sig.Signers) < 3; {
		sub := cur.Subject.String()
		if seen[sub] {
			break
		}
		seen[sub] = true
		sig.Signers = append(sig.Signers, truncate(sub, 160))
		if bytes.Equal(cur.RawIssuer, cur.RawSubject) {
			break
		}
		var next *x509.Certificate
		for _, c := range certs {
			if bytes.Equal(c.RawSubject, cur.RawIssuer) {
				next = c
				break
			}
		}
		cur = next
	}
	if len(sig.Signers) == 0 {
		return nil
	}
	return sig
}

// ───────────────────────── ZIP 内文件读取 ─────────────────────────

func readZipFile(zr *zip.Reader, name string, max int64) []byte {
	for _, f := range zr.File {
		if f.Name != name {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil
		}
		defer rc.Close()
		b, _ := io.ReadAll(io.LimitReader(rc, max))
		return b
	}
	return nil
}

// zipSignature 找 META-INF/*.RSA|DSA|EC 里的 PKCS#7 证书（APK v1 签名 / JAR 签名）。
func zipSignature(zr *zip.Reader) *Signature {
	for _, f := range zr.File {
		up := strings.ToUpper(f.Name)
		if !strings.HasPrefix(up, "META-INF/") {
			continue
		}
		if !(strings.HasSuffix(up, ".RSA") || strings.HasSuffix(up, ".DSA") || strings.HasSuffix(up, ".EC")) {
			continue
		}
		if sig := parsePKCS7Certs(readZipFile(zr, f.Name, 2<<20)); sig != nil {
			return sig
		}
	}
	return nil
}

func jarMainClass(manifest []byte) string {
	for _, line := range strings.Split(string(manifest), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if v, ok := strings.CutPrefix(strings.ToLower(line), "main-class:"); ok && v != "" {
			return truncate(strings.TrimSpace(v), 200)
		}
	}
	return ""
}

// ───────────────────── Android 二进制 Manifest ─────────────────────

type androidManifest struct {
	Package     string
	Permissions []string
	Components  []string
	MinSDK      string
	TargetSDK   string
	Debuggable  bool
	Cleartext   bool
	// 安全相关开关与组件细节。
	SharedUserID          string
	AllowBackup           string // "" 表示未声明，保留 null/true/false 三态区别
	NetworkSecurityConfig string // 资源引用（@0x...）或内联配置
	Authorities           []string
	Actions               []string
	DataSchemes           []string
}

const (
	axmlTypeStringPool  = 0x0001
	axmlTypeResourceMap = 0x0180
	axmlTypeStartEl     = 0x0102
	axmlTypeEndEl       = 0x0103

	axmlTypeRef    = 0x01
	axmlTypeString = 0x03
	axmlTypeIntDec = 0x10
	axmlTypeIntHex = 0x11
	axmlTypeBool   = 0x12
)

// parseAndroidManifest 解析编译后的二进制 AndroidManifest.xml（AXML）。
// 只取规划/利用最相关的字段：包名、权限、导出组件、SDK 版本、调试/明文开关。
func parseAndroidManifest(raw []byte) *androidManifest {
	if len(raw) < 8 || binary.LittleEndian.Uint16(raw[0:2]) != 0x0003 {
		return nil
	}
	total := int(binary.LittleEndian.Uint32(raw[4:8]))
	if total <= 0 || total > len(raw) {
		total = len(raw)
	}
	var pool []string
	off := int(binary.LittleEndian.Uint16(raw[2:4]))
	for off+8 <= total {
		typ := binary.LittleEndian.Uint16(raw[off:])
		hsize := int(binary.LittleEndian.Uint16(raw[off+2:]))
		size := int(binary.LittleEndian.Uint32(raw[off+4:]))
		if size < 8 || off+size > total || hsize < 8 || hsize > size {
			break
		}
		if typ == axmlTypeStringPool {
			pool = parseAXMLStringPool(raw[off : off+size])
			break // 字符串池永远在最前，拿到即可开始解析元素
		}
		off += size
	}
	if len(pool) == 0 {
		return nil
	}

	type node struct {
		name         string
		attrs        map[string]string
		intentFilter bool
	}
	var stack []*node
	am := &androidManifest{}
	componentNames := map[string]bool{
		"activity": true, "activity-alias": true, "service": true,
		"receiver": true, "provider": true,
	}
	for off+8 <= total {
		typ := binary.LittleEndian.Uint16(raw[off:])
		size := int(binary.LittleEndian.Uint32(raw[off+4:]))
		if size < 8 || off+size > total {
			break
		}
		chunk := raw[off : off+size]
		switch typ {
		case axmlTypeStartEl:
			name, attrs := parseAXMLStart(chunk, pool)
			if name == "" {
				break
			}
			cur := &node{name: name, attrs: attrs}
			stack = append(stack, cur)
			if name == "intent-filter" && len(stack) >= 2 {
				stack[len(stack)-2].intentFilter = true
			}
			switch name {
			case "manifest":
				if v := attrs["package"]; v != "" {
					am.Package = truncate(v, 200)
				}
				if v := attrs["sharedUserId"]; v != "" {
					am.SharedUserID = truncate(v, 160)
				}
			case "uses-sdk":
				am.MinSDK = attrs["minSdkVersion"]
				am.TargetSDK = attrs["targetSdkVersion"]
			case "uses-permission", "uses-permission-sdk-23":
				if v := attrs["name"]; v != "" && len(am.Permissions) < 40 {
					am.Permissions = append(am.Permissions, truncate(v, 160))
				}
			case "application":
				am.Debuggable = attrs["debuggable"] == "true"
				am.Cleartext = attrs["usesCleartextTraffic"] == "true"
				if v := attrs["allowBackup"]; v != "" {
					am.AllowBackup = v
				}
				if v := attrs["networkSecurityConfig"]; v != "" {
					am.NetworkSecurityConfig = truncate(v, 160)
				}
			case "provider":
				// authorities 是分号分隔的授权标识列表（个别工具用逗号）。
				for _, a := range strings.FieldsFunc(attrs["authorities"], func(r rune) bool { return r == ';' || r == ',' }) {
					a = strings.TrimSpace(a)
					if a != "" && len(am.Authorities) < 10 {
						am.Authorities = append(am.Authorities, truncate(a, 160))
					}
				}
			case "action":
				if len(stack) >= 2 && stack[len(stack)-2].name == "intent-filter" {
					if v := attrs["name"]; v != "" && len(am.Actions) < 20 {
						am.Actions = append(am.Actions, truncate(v, 160))
					}
				}
			case "data":
				if len(stack) >= 2 && stack[len(stack)-2].name == "intent-filter" {
					v := attrs["scheme"]
					if v == "" {
						v = attrs["host"]
					}
					if v != "" && len(am.DataSchemes) < 20 {
						am.DataSchemes = append(am.DataSchemes, truncate(v, 120))
					}
				}
			}
		case axmlTypeEndEl:
			if len(chunk) < 24 || len(stack) == 0 {
				break
			}
			popped := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if componentNames[popped.name] && len(am.Components) < 30 {
				exported := popped.attrs["exported"]
				// exported 缺省 + 带 intent-filter = 系统默认对外暴露，值得记一笔。
				if exported == "true" || (exported == "" && popped.intentFilter) {
					name := popped.attrs["name"]
					if name == "" {
						name = "(unnamed)"
					}
					am.Components = append(am.Components, truncate(popped.name+" "+name, 200))
				}
			}
		}
		off += size
	}
	return am
}

// parseAXMLStringPool 解析 ResStringPool 头 + UTF-8/UTF-16 字符串。
func parseAXMLStringPool(chunk []byte) []string {
	if len(chunk) < 28 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(chunk[8:]))
	flags := binary.LittleEndian.Uint32(chunk[16:])
	stringsStart := int(binary.LittleEndian.Uint32(chunk[20:]))
	hsize := int(binary.LittleEndian.Uint16(chunk[2:]))
	if hsize < 28 {
		hsize = 28
	}
	utf8Pool := flags&0x100 != 0
	if count < 0 || count > 1_000_000 {
		return nil
	}
	out := make([]string, 0, count)
	for i := 0; i < count; i++ {
		o := hsize + i*4
		if o+4 > len(chunk) {
			break
		}
		so := stringsStart + int(binary.LittleEndian.Uint32(chunk[o:]))
		if so < 0 || so >= len(chunk) {
			out = append(out, "")
			continue
		}
		if utf8Pool {
			l, n := axmlLen8(chunk[so:])
			start := so + n
			end := start + l
			if end > len(chunk) {
				end = len(chunk)
			}
			if start > end {
				out = append(out, "")
				continue
			}
			out = append(out, string(chunk[start:end]))
			continue
		}
		l := int(binary.LittleEndian.Uint16(chunk[so:]))
		hdr := 2
		if l&0x8000 != 0 && so+4 <= len(chunk) {
			l = (l&0x7fff)<<16 | int(binary.LittleEndian.Uint16(chunk[so+2:]))
			hdr = 4
		}
		start := so + hdr
		end := start + l*2
		if end > len(chunk) {
			end = len(chunk)
		}
		if start > end {
			out = append(out, "")
			continue
		}
		u := make([]uint16, 0, l)
		for p := start; p+1 < end; p += 2 {
			u = append(u, binary.LittleEndian.Uint16(chunk[p:]))
		}
		out = append(out, string(utf16.Decode(u)))
	}
	return out
}

// axmlLen8 解析 UTF-8 字符串池的长度前缀（1 或 2 字节）。
func axmlLen8(b []byte) (int, int) {
	if len(b) == 0 {
		return 0, 0
	}
	if b[0]&0x80 == 0 {
		return int(b[0]), 1
	}
	if len(b) < 2 {
		return 0, 1
	}
	return int(b[0]&0x7f)<<8 | int(b[1]), 2
}

// parseAXMLStart 解析一个 start-element chunk，返回元素名与属性表。
func parseAXMLStart(chunk []byte, pool []string) (string, map[string]string) {
	if len(chunk) < 36 {
		return "", nil
	}
	name := poolAt(pool, binary.LittleEndian.Uint32(chunk[20:]))
	attrStart := int(binary.LittleEndian.Uint16(chunk[24:]))
	attrSize := int(binary.LittleEndian.Uint16(chunk[26:]))
	attrCount := int(binary.LittleEndian.Uint16(chunk[28:]))
	if attrSize < 20 {
		return name, nil
	}
	attrs := make(map[string]string, attrCount)
	base := 16 + attrStart // attrExt 从 chunk+16 开始，attrStart 相对它
	for i := 0; i < attrCount; i++ {
		p := base + i*attrSize
		if p+20 > len(chunk) {
			break
		}
		an := poolAt(pool, binary.LittleEndian.Uint32(chunk[p+4:]))
		if an == "" {
			continue
		}
		raw := binary.LittleEndian.Uint32(chunk[p+8:])
		dtype := chunk[p+15]
		data := binary.LittleEndian.Uint32(chunk[p+16:])
		attrs[an] = axmlValue(pool, raw, dtype, data)
	}
	return name, attrs
}

func axmlValue(pool []string, raw uint32, dtype byte, data uint32) string {
	switch dtype {
	case axmlTypeRef:
		// 资源引用没有内联值，用 @0x<id> 表示「存在配置但内容在资源表里」。
		return fmt.Sprintf("@0x%08x", data)
	case axmlTypeString:
		return poolAt(pool, data)
	case axmlTypeBool:
		if data != 0 {
			return "true"
		}
		return "false"
	case axmlTypeIntDec:
		return strconv.FormatInt(int64(int32(data)), 10)
	case axmlTypeIntHex:
		return fmt.Sprintf("0x%x", data)
	}
	if raw != 0xffffffff {
		if v := poolAt(pool, raw); v != "" {
			return v
		}
	}
	return ""
}

func poolAt(pool []string, idx uint32) string {
	if int(idx) < len(pool) {
		return pool[idx]
	}
	return ""
}

// ───────────────────────── PE 导出表 ─────────────────────────

// peExportNames 按 IMAGE_EXPORT_DIRECTORY 读导出名（RVA→文件偏移换算需要节表）。
func peExportNames(data []byte, dirRVA, dirSize uint32, sections []*pe.Section) []string {
	off := peRVAToOffset(dirRVA, sections)
	if off <= 0 || off+40 > len(data) {
		return nil
	}
	numNames := binary.LittleEndian.Uint32(data[off+24:])
	namesRVA := binary.LittleEndian.Uint32(data[off+32:])
	if numNames == 0 || numNames > 4096 || namesRVA == 0 {
		return nil
	}
	namesOff := peRVAToOffset(namesRVA, sections)
	if namesOff <= 0 {
		return nil
	}
	out := make([]string, 0, 80)
	for i := uint32(0); i < numNames && len(out) < 80; i++ {
		p := namesOff + int(i)*4
		if p+4 > len(data) {
			break
		}
		nameOff := peRVAToOffset(binary.LittleEndian.Uint32(data[p:]), sections)
		if nameOff <= 0 || nameOff >= len(data) {
			continue
		}
		end := nameOff
		for end < len(data) && data[end] != 0 && end-nameOff < 256 {
			end++
		}
		if name := string(data[nameOff:end]); name != "" {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// peRVAToOffset 把 RVA 换算成文件偏移：命中节区按 VirtualAddress 对齐；
// 落在头部的 RVA（< 第一个节区起始）按 1:1 处理。
func peRVAToOffset(rva uint32, sections []*pe.Section) int {
	for _, s := range sections {
		size := s.VirtualSize
		if s.Size > size {
			size = s.Size
		}
		if rva >= s.VirtualAddress && rva < s.VirtualAddress+size {
			return int(s.Offset + (rva - s.VirtualAddress))
		}
	}
	if rva < 0x1000 {
		return int(rva)
	}
	return 0
}

// ───────────────────────── Mach-O ─────────────────────────

// isMachO 识别 thin/fat Mach-O。0xCAFEBABE 与 Java class 冲突，用 fat 架构数区分
// （Java class 的 minor/major 版本远大于 32）。
func isMachO(b []byte) bool {
	if len(b) < 8 {
		return false
	}
	switch binary.BigEndian.Uint32(b[:4]) {
	case 0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe:
		return true
	case 0xcafebabe, 0xbebafeca:
		n := binary.BigEndian.Uint32(b[4:8])
		return n > 0 && n < 32
	}
	return false
}

func fillMachO(path string, m *Meta) string {
	m.Format = "Mach-O"
	m.Machine = "unknown"
	f, err := macho.Open(path)
	if err != nil {
		if fat, ferr := macho.OpenFat(path); ferr == nil {
			defer fat.Close()
			if len(fat.Arches) > 0 {
				fillMachOFile(fat.Arches[0].File, m)
			}
			return "macho"
		}
		m.Note = "Mach-O 解析失败：" + err.Error()
		return "macho"
	}
	defer f.Close()
	fillMachOFile(f, m)
	return "macho"
}

func fillMachOFile(f *macho.File, m *Meta) {
	m.Machine = f.Cpu.String()
	switch f.Type {
	case macho.TypeExec:
		m.Magic = "executable"
	case macho.TypeDylib:
		m.Magic = "dylib"
	case macho.TypeObj:
		m.Magic = "object"
	default:
		m.Magic = fmt.Sprintf("type-%d", uint32(f.Type))
	}
	if f.Flags&macho.FlagPIE != 0 {
		m.Mitigations = append(m.Mitigations, "PIE")
	}
	signed := false
	for _, l := range f.Loads {
		if lb, ok := l.(macho.LoadBytes); ok && len(lb) >= 4 {
			// LC_CODE_SIGNATURE = 0x1d
			if binary.LittleEndian.Uint32(lb) == 0x1d {
				signed = true
			}
		}
	}
	m.Signed = signed
	if libs, err := f.ImportedLibraries(); err == nil {
		for i, lib := range libs {
			if i >= 30 {
				break
			}
			m.Imports = append(m.Imports, ImportGroup{DLL: lib})
		}
	}
	for i, s := range f.Sections {
		if i >= 40 {
			break
		}
		si := SectionInfo{Name: s.Seg + "," + s.Name, Size: uint32(s.Size)}
		if s.Size > 0 && s.Size <= 8<<20 {
			buf := make([]byte, int(s.Size))
			if _, err := s.ReadAt(buf, 0); err == nil {
				si.Entropy = shannonEntropy(buf)
			}
		}
		m.Sections = append(m.Sections, si)
	}
}

// ───────────────────────── WebAssembly ─────────────────────────

func isWASM(b []byte) bool {
	return len(b) >= 8 && b[0] == 0x00 && b[1] == 'a' && b[2] == 's' && b[3] == 'm'
}

func fillWASM(data []byte, m *Meta) string {
	m.Format = "WebAssembly"
	m.Machine = "wasm"
	if len(data) >= 8 {
		m.Magic = fmt.Sprintf("version %d", binary.LittleEndian.Uint32(data[4:8]))
	}
	p := 8
	for p < len(data) && len(m.Sections) < 40 {
		id := data[p]
		p++
		size, n := uleb128(data[p:])
		if n == 0 {
			break
		}
		p += n
		if size < 0 || p+size > len(data) {
			break
		}
		body := data[p : p+size]
		p += size
		switch id {
		case 0: // custom
			if name, _, ok := wasmName(body, 0); ok {
				m.Sections = append(m.Sections, SectionInfo{Name: "custom:" + name, Size: uint32(size)})
			}
		case 2: // import
			collectWasmImports(body, m)
			m.Sections = append(m.Sections, SectionInfo{Name: "import", Size: uint32(size)})
		case 7: // export
			collectWasmExports(body, m)
			m.Sections = append(m.Sections, SectionInfo{Name: "export", Size: uint32(size)})
		default:
			m.Sections = append(m.Sections, SectionInfo{Name: wasmSectionName(id), Size: uint32(size)})
		}
	}
	return "wasm"
}

func wasmSectionName(id byte) string {
	switch id {
	case 1:
		return "type"
	case 3:
		return "function"
	case 4:
		return "table"
	case 5:
		return "memory"
	case 6:
		return "global"
	case 8:
		return "start"
	case 9:
		return "element"
	case 10:
		return "code"
	case 11:
		return "data"
	case 12:
		return "datacount"
	}
	return fmt.Sprintf("section-%d", id)
}

// uleb128 解析无符号 LEB128，返回数值与消耗字节数。
func uleb128(b []byte) (int, int) {
	v, shift := 0, 0
	for i, c := range b {
		v |= int(c&0x7f) << shift
		if c&0x80 == 0 {
			return v, i + 1
		}
		shift += 7
		if shift > 28 {
			return 0, 0
		}
	}
	return 0, 0
}

// wasmName 读一个 length-prefixed UTF-8 名称，返回名称与新的偏移。
func wasmName(b []byte, p int) (string, int, bool) {
	if p < 0 || p >= len(b) {
		return "", p, false
	}
	l, n := uleb128(b[p:])
	if n == 0 {
		return "", p, false
	}
	start := p + n
	end := start + l
	if end > len(b) {
		return "", p, false
	}
	return string(b[start:end]), end, true
}

func collectWasmImports(body []byte, m *Meta) {
	count, p := uleb128(body)
	if count < 0 || count > 10000 {
		return
	}
	byModule := map[string][]string{}
	for i := 0; i < count && p < len(body); i++ {
		mod, np, ok := wasmName(body, p)
		if !ok {
			return
		}
		field, np2, ok := wasmName(body, np)
		if !ok {
			return
		}
		p = np2
		if p >= len(body) {
			return
		}
		kind := body[p]
		p++
		// 跳过描述符：函数=typeidx；表/内存=limits；全局=valtype+mut。
		switch kind {
		case 0:
			_, n := uleb128(body[p:])
			p += n
		case 1:
			if p < len(body) {
				p++
			}
			p += wasmLimitsLen(body[p:])
		case 2:
			p += wasmLimitsLen(body[p:])
		case 3:
			p += 2
		}
		if len(byModule[mod]) < 8 {
			byModule[mod] = append(byModule[mod], field)
		}
	}
	mods := make([]string, 0, len(byModule))
	for mod := range byModule {
		mods = append(mods, mod)
	}
	for i, mod := range mods {
		if i >= 30 {
			break
		}
		m.Imports = append(m.Imports, ImportGroup{DLL: mod, Funcs: byModule[mod]})
	}
}

// wasmLimitsLen 返回一个 limits 结构占用的字节数（flags + min + 可选 max）。
func wasmLimitsLen(b []byte) int {
	flags, n := uleb128(b)
	if n == 0 {
		return 0
	}
	total := n
	_, mn := uleb128(b[total:])
	total += mn
	if flags&0x01 != 0 {
		_, mx := uleb128(b[total:])
		total += mx
	}
	return total
}

func collectWasmExports(body []byte, m *Meta) {
	count, p := uleb128(body)
	if count < 0 || count > 10000 {
		return
	}
	for i := 0; i < count && p < len(body); i++ {
		name, np, ok := wasmName(body, p)
		if !ok {
			return
		}
		p = np
		if p >= len(body) {
			return
		}
		p++ // kind
		_, n := uleb128(body[p:])
		p += n
		if name != "" && len(m.Exports) < 80 {
			m.Exports = append(m.Exports, name)
		}
	}
}
