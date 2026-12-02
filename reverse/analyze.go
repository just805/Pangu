package reverse

// 桌面客户端/二进制静态 triage（P0）：不执行样本，只做确定性解析。
// 覆盖 Windows PE（头/节区/导入导出/签名证书/.NET/加壳特征）、ELF（节区熵/
// 动态导入导出/缓解措施/解释器）、Mach-O（架构/导入/节区/PIE）、WebAssembly
// （导入导出/节区）、ZIP 类（APK 二进制 Manifest+签名证书 / JAR）与 Electron
// asar 识别；原生反编译在 server 侧接入（Ghidra/ILSpy/JADX/asar）。

import (
	"archive/zip"
	"bytes"
	"debug/elf"
	"debug/pe"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

type SectionInfo struct {
	Name       string  `json:"name"`
	Size       uint32  `json:"size"`
	Entropy    float64 `json:"entropy"`
	Executable bool    `json:"executable,omitempty"`
	Writable   bool    `json:"writable,omitempty"`
}

type ImportGroup struct {
	DLL   string   `json:"dll"`
	Funcs []string `json:"funcs"`
}

// Signature 是代码签名证书的轻量摘要：谁签的、叶子证书是否过期、是否自签。
// 不做信任链与时间戳校验——离线环境没有根证书库，且已加时间戳的签名即使证书
// 过期仍可能有效，所以 Expired 只代表「叶子证书 NotAfter 已过」，需结合语境判断。
type Signature struct {
	Signers    []string `json:"signers,omitempty"`
	Expired    bool     `json:"expired,omitempty"`
	SelfSigned bool     `json:"self_signed,omitempty"`
	// Schemes 命中的签名方案（APK：v1/v2/v3）；SHA256 是叶子证书 DER 的指纹。
	Schemes []string `json:"schemes,omitempty"`
	SHA256  string   `json:"sha256,omitempty"`
}

type Meta struct {
	Format      string        `json:"format"`
	Machine     string        `json:"machine,omitempty"`
	Magic       string        `json:"magic,omitempty"`
	Subsystem   string        `json:"subsystem,omitempty"`
	Timestamp   string        `json:"timestamp,omitempty"`
	EntryPoint  uint64        `json:"entry_point,omitempty"`
	ImageBase   uint64        `json:"image_base,omitempty"`
	DotNet      bool          `json:"dotnet,omitempty"`
	Signed      bool          `json:"signed,omitempty"`
	Packer      string        `json:"packer,omitempty"`
	PDB         string        `json:"pdb,omitempty"`
	Interpreter string        `json:"interpreter,omitempty"`
	Signature   *Signature    `json:"signature,omitempty"`
	Mitigations []string      `json:"mitigations,omitempty"`
	Sections    []SectionInfo `json:"sections,omitempty"`
	Imports     []ImportGroup `json:"imports,omitempty"`
	Exports     []string      `json:"exports,omitempty"`
	URLs        []string      `json:"urls,omitempty"`
	Domains     []string      `json:"domains,omitempty"`
	StringsTop  []string      `json:"strings_top,omitempty"`
	StringCount int           `json:"string_count"`
	SecretCount int           `json:"secret_count"`
	Note        string        `json:"note,omitempty"`
	// ── APK/JAR 专项（仅对应类型填充）──
	Package            string   `json:"package,omitempty"`
	Permissions        []string `json:"permissions,omitempty"`
	ExportedComponents []string `json:"exported_components,omitempty"`
	MinSDK             string   `json:"min_sdk,omitempty"`
	TargetSDK          string   `json:"target_sdk,omitempty"`
	Debuggable         bool     `json:"debuggable,omitempty"`
	Cleartext          bool     `json:"cleartext_traffic,omitempty"`
	MainClass          string   `json:"main_class,omitempty"`
	// FileEntries 是 ZIP 条目名（此前误塞进 StringsTop，已分离）；DexStrings 是
	// 从 classes*.dex 字符串表抽取的条数。
	FileEntries []string `json:"file_entries,omitempty"`
	DexStrings  int      `json:"dex_strings,omitempty"`
	// 以下为 AndroidManifest 的安全相关开关与组件细节。
	SharedUserID          string   `json:"shared_user_id,omitempty"`
	AllowBackup           string   `json:"allow_backup,omitempty"`
	NetworkSecurityConfig string   `json:"network_security_config,omitempty"`
	ProviderAuthorities   []string `json:"provider_authorities,omitempty"`
	IntentActions         []string `json:"intent_actions,omitempty"`
	IntentData            []string `json:"intent_data,omitempty"`
}

// Result 是一次静态分析的结果。
type Result struct {
	Kind    string   `json:"kind"`
	Meta    Meta     `json:"metadata"`
	Secrets []Secret `json:"secrets"`
}

// Analyze 对上传样本做静态 triage + 敏感信息扫描。绝不执行样本。
// 默认上限 512MB；服务端入口用 AnalyzeLimit 传入可配置的上限。
func Analyze(path, originalName string) (*Result, error) {
	return AnalyzeLimit(path, originalName, defaultAnalyzeBytes)
}

// AnalyzeLimit 与 Analyze 相同，但由调用方指定整块读入内存的大小上限。
// 静态 triage 需要完整数据（ZIP 的中央目录在文件尾、字符串扫描是全量的），
// 超过上限时明确报错，而不是把大文件读进内存导致 OOM。
func AnalyzeLimit(path, originalName string, maxBytes int64) (*Result, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if maxBytes > 0 && fi.Size() > maxBytes {
		return nil, fmt.Errorf("样本超过静态分析上限（%d MB），可调大 PANGU_MAX_ANALYZE_MB", maxBytes>>20)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	secrets, interesting, urls, domains, stringCount := extractSecrets(data)
	res := &Result{Kind: "binary", Secrets: secrets}
	res.Meta.Format = "binary"
	res.Meta.URLs = urls
	res.Meta.Domains = domains
	res.Meta.StringsTop = interesting
	res.Meta.StringCount = stringCount
	res.Meta.SecretCount = len(secrets)

	switch {
	case isMZ(data):
		if f, err := pe.Open(path); err == nil {
			defer f.Close()
			res.Kind = "pe"
			fillPE(f, data, &res.Meta)
			for i := range res.Secrets {
				res.Secrets[i].Section = peSectionForOffset(f, res.Secrets[i].Offset)
			}
		} else {
			res.Kind = "pe-invalid"
			res.Meta.Format = "PE (解析失败)"
			res.Meta.Note = "MZ 头存在但 PE 解析失败：" + err.Error()
		}
	case isELF(data):
		res.Kind = "elf"
		fillELF(path, &res.Meta)
	case isMachO(data):
		res.Kind = fillMachO(path, &res.Meta)
	case isWASM(data):
		res.Kind = fillWASM(data, &res.Meta)
	case isZIP(data):
		var extra []Secret
		res.Kind, extra = fillZIP(data, &res.Meta)
		if len(extra) > 0 {
			// APK 的 dex 字符串扫描结果与原始字节扫描合并去重。
			res.Secrets = mergeSecretLists(res.Secrets, extra)
			res.Meta.SecretCount = len(res.Secrets)
		}
	case isASAR(originalName, data):
		res.Kind = "electron-asar"
		res.Meta.Format = "Electron ASAR"
		res.Meta.Note = "检测到 Electron asar 包；解包与 JS 审计在后续批次接入。"
	default:
		res.Kind = "binary"
		res.Meta.Format = "unknown"
		res.Meta.Note = "未识别为 PE/ELF/ZIP/ASAR，仅做字符串与秘密扫描。"
	}
	return res, nil
}

const defaultAnalyzeBytes = 512 << 20 // Analyze 的默认上限；服务端传可配置值

func fillPE(f *pe.File, data []byte, m *Meta) {
	m.Format = "PE"
	m.Machine = peMachineName(f.Machine)
	m.Timestamp = time.Unix(int64(f.TimeDateStamp), 0).UTC().Format(time.RFC3339)

	var dllChars uint16
	var secOff, secSize, expRVA, expSize uint32
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		m.Magic = "PE32"
		m.Subsystem = peSubsystemName(oh.Subsystem)
		m.EntryPoint = uint64(oh.AddressOfEntryPoint)
		m.ImageBase = uint64(oh.ImageBase)
		dllChars = oh.DllCharacteristics
		m.DotNet = oh.DataDirectory[14].VirtualAddress != 0
		m.Signed = oh.DataDirectory[4].VirtualAddress != 0
		secOff, secSize = oh.DataDirectory[4].VirtualAddress, oh.DataDirectory[4].Size
		expRVA, expSize = oh.DataDirectory[0].VirtualAddress, oh.DataDirectory[0].Size
	case *pe.OptionalHeader64:
		m.Magic = "PE32+"
		m.Subsystem = peSubsystemName(oh.Subsystem)
		m.EntryPoint = uint64(oh.AddressOfEntryPoint)
		m.ImageBase = oh.ImageBase
		dllChars = oh.DllCharacteristics
		m.DotNet = oh.DataDirectory[14].VirtualAddress != 0
		m.Signed = oh.DataDirectory[4].VirtualAddress != 0
		secOff, secSize = oh.DataDirectory[4].VirtualAddress, oh.DataDirectory[4].Size
		expRVA, expSize = oh.DataDirectory[0].VirtualAddress, oh.DataDirectory[0].Size
	}

	if dllChars&0x0040 != 0 {
		m.Mitigations = append(m.Mitigations, "ASLR")
	}
	if dllChars&0x0100 != 0 {
		m.Mitigations = append(m.Mitigations, "DEP")
	}
	if dllChars&0x4000 != 0 {
		m.Mitigations = append(m.Mitigations, "CFG")
	}
	if dllChars&0x0020 != 0 {
		m.Mitigations = append(m.Mitigations, "HighEntropyVA")
	}

	for _, s := range f.Sections {
		name := strings.TrimRight(s.Name, "\x00")
		si := SectionInfo{
			Name:       name,
			Size:       s.Size,
			Executable: s.Characteristics&0x20000000 != 0,
			Writable:   s.Characteristics&0x80000000 != 0,
		}
		n := int64(s.Size)
		if n > 8<<20 {
			n = 8 << 20
		}
		if n > 0 {
			buf := make([]byte, n)
			if _, err := s.ReadAt(buf, 0); err == nil {
				si.Entropy = shannonEntropy(buf)
			}
		}
		m.Sections = append(m.Sections, si)
		if p := packerFromSection(name); p != "" && m.Packer == "" {
			m.Packer = p
		}
		if si.Executable && si.Entropy >= 7.2 && m.Packer == "" {
			m.Packer = "疑似加壳（高熵可执行节区）"
		}
	}

	syms, _ := f.ImportedSymbols()
	byDLL := map[string][]string{}
	for _, sym := range syms {
		// debug/pe 的格式是 "函数名:DLL名"（与直觉相反）。
		fn, dll, ok := strings.Cut(sym, ":")
		if !ok || dll == "" || fn == "" {
			continue
		}
		if len(byDLL[dll]) < 12 {
			byDLL[dll] = append(byDLL[dll], fn)
		}
	}
	dlls := make([]string, 0, len(byDLL))
	for dll := range byDLL {
		dlls = append(dlls, dll)
	}
	sort.Strings(dlls)
	for i, dll := range dlls {
		if i >= 30 {
			break
		}
		m.Imports = append(m.Imports, ImportGroup{DLL: dll, Funcs: byDLL[dll]})
	}
	// 导出表：debug/pe 不暴露，按 IMAGE_EXPORT_DIRECTORY 自己读名字表。
	if expRVA != 0 && expSize != 0 {
		m.Exports = peExportNames(data, expRVA, expSize, f.Sections)
	}
	// 代码签名：目录项存在只代表「有签名数据」，这里再取证书主体/有效期，
	// 让规划者能判断「签名是否过期/自签」（不做信任链校验）。
	if m.Signed && secSize > 0 {
		m.Signature = peSignatureInfo(data, secOff, secSize)
	}

	head := data
	if len(head) > 16<<20 {
		head = head[:16<<20]
	}
	if p := pdbPathRe.Find(head); len(p) > 0 {
		m.PDB = truncate(string(p), 260)
	}
	if m.DotNet {
		m.Note = "检测到 .NET/CLR；可接入 ILSpy 反编译（后续批次）。"
	}
}

// fillELF 解析 ELF：节区（含熵/权限位）、动态导入导出、解释器与缓解措施。
// 静态链接样本没有 PT_INTERP/.dynsym，此时给出明确提示而不是空白。
func fillELF(path string, m *Meta) {
	m.Format = "ELF"
	m.Machine = "unknown"
	f, err := elf.Open(path)
	if err != nil {
		m.Note = "ELF 解析失败：" + err.Error()
		return
	}
	defer f.Close()
	m.Machine = shortELFMachine(f.Machine.String())
	m.Magic = f.Class.String()
	m.EntryPoint = f.Entry
	if f.Type == elf.ET_DYN {
		m.Mitigations = append(m.Mitigations, "PIE")
	}

	sections := make([]SectionInfo, 0, 40)
	for _, s := range f.Sections {
		if len(sections) >= 40 {
			break
		}
		si := SectionInfo{
			Name:       s.Name,
			Size:       uint32(s.Size),
			Executable: s.Flags&elf.SHF_EXECINSTR != 0,
			Writable:   s.Flags&elf.SHF_WRITE != 0,
		}
		if s.Type != elf.SHT_NOBITS && s.Size > 0 && s.Size <= 8<<20 {
			if b, err := s.Data(); err == nil {
				si.Entropy = shannonEntropy(b)
			}
		}
		if si.Executable && si.Entropy >= 7.2 && m.Packer == "" {
			m.Packer = "疑似加壳（高熵可执行节区）"
		}
		sections = append(sections, si)
	}
	m.Sections = sections

	if sec := f.Section(".interp"); sec != nil {
		if b, err := sec.Data(); err == nil {
			m.Interpreter = strings.TrimRight(string(b), "\x00")
		}
	}

	imported := map[string]bool{}
	if syms, err := f.ImportedSymbols(); err == nil && len(syms) > 0 {
		byLib := map[string][]string{}
		for _, sym := range syms {
			lib, fn := sym.Library, sym.Name
			if lib == "" || fn == "" {
				continue
			}
			imported[fn] = true
			if len(byLib[lib]) < 12 {
				byLib[lib] = append(byLib[lib], fn)
			}
		}
		libs := make([]string, 0, len(byLib))
		for lib := range byLib {
			libs = append(libs, lib)
		}
		sort.Strings(libs)
		for i, lib := range libs {
			if i >= 30 {
				break
			}
			m.Imports = append(m.Imports, ImportGroup{DLL: lib, Funcs: byLib[lib]})
		}
	}
	if dyn, err := f.DynamicSymbols(); err == nil {
		for _, s := range dyn {
			if s.Section == elf.SHN_UNDEF || s.Name == "" || elf.ST_BIND(s.Info) != elf.STB_GLOBAL {
				continue
			}
			m.Exports = append(m.Exports, s.Name)
			if len(m.Exports) >= 80 {
				break
			}
		}
	}

	// 缓解措施：只报能确定的事实，不猜。
	for _, p := range f.Progs {
		switch p.Type {
		case elf.PT_GNU_STACK:
			if p.Flags&elf.PF_X == 0 {
				m.Mitigations = append(m.Mitigations, "NX")
			}
		case elf.PT_GNU_RELRO:
			m.Mitigations = append(m.Mitigations, "RELRO")
		}
	}
	if imported["__stack_chk_fail"] {
		m.Mitigations = append(m.Mitigations, "StackCanary")
	}
	for n := range imported {
		if strings.HasSuffix(n, "_chk") {
			m.Mitigations = append(m.Mitigations, "FORTIFY")
			break
		}
	}
	if f.Section(".symtab") == nil {
		m.Mitigations = append(m.Mitigations, "Stripped")
	}
	if len(m.Imports) == 0 {
		m.Note = "无动态导入：可能是静态链接或已加壳；反编译（Ghidra）耗时会更长。"
	}
}

// shortELFMachine 把 EM_X86_64 之类压成 X86_64，便于与其他格式的架构名对齐。
func shortELFMachine(s string) string {
	if v, ok := strings.CutPrefix(s, "EM_"); ok {
		return v
	}
	return s
}

func fillZIP(data []byte, m *Meta) (string, []Secret) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		m.Format = "ZIP (解析失败)"
		m.Note = err.Error()
		return "zip", nil
	}
	kind := "zip"
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
		if f.Name == "AndroidManifest.xml" {
			kind = "apk"
		}
		if f.Name == "META-INF/MANIFEST.MF" && kind == "zip" {
			kind = "jar"
		}
		if len(names) >= 300 {
			break
		}
	}
	// 条目名属于包结构，不是「值得关注的字符串」，单独放 FileEntries。
	m.FileEntries = names
	var extra []Secret
	switch kind {
	case "apk":
		m.Format = "Android APK"
		if am := parseAndroidManifest(readZipFile(zr, "AndroidManifest.xml", 8<<20)); am != nil {
			m.Package = am.Package
			m.Permissions = am.Permissions
			m.ExportedComponents = am.Components
			m.MinSDK = am.MinSDK
			m.TargetSDK = am.TargetSDK
			m.Debuggable = am.Debuggable
			m.Cleartext = am.Cleartext
			m.SharedUserID = am.SharedUserID
			m.AllowBackup = am.AllowBackup
			m.NetworkSecurityConfig = am.NetworkSecurityConfig
			m.ProviderAuthorities = am.Authorities
			m.IntentActions = am.Actions
			m.IntentData = am.DataSchemes
			m.Note = "已解析二进制 AndroidManifest（包名/权限/组件/安全开关）；dex 字符串表已纳入 URL/域名/凭据扫描；签名识别 v1/v2/v3。实现细节用 jadx 反编译。"
		} else {
			m.Note = "检测到 APK，但 AndroidManifest 解析失败（可能已加固/非常规布局）；用 jadx/apktool 处理。"
		}
		// 签名：优先 v2/v3 Signing Block，失败回退 v1（META-INF）。
		if sig, _ := apkSignatureInfo(data); sig != nil {
			m.Signature = sig
			m.Signed = true
		} else if sig := zipSignature(zr); sig != nil {
			sig.Schemes = []string{"v1"}
			m.Signature = sig
			m.Signed = true
		}
		// dex 字符串在 ZIP 内是压缩的，必须解压后再扫。
		text, dexCount := dexStrings(zr)
		m.DexStrings = dexCount
		extra = mergeAPKDexFindings(text, m)
	case "jar":
		m.Format = "Java JAR"
		m.MainClass = jarMainClass(readZipFile(zr, "META-INF/MANIFEST.MF", 1<<20))
		if sig := zipSignature(zr); sig != nil {
			m.Signature = sig
			m.Signed = true
		}
		m.Note = "检测到 JAR；可直接用 jadx 反编译，签名信息见上。"
	default:
		m.Format = "ZIP"
	}
	return kind, extra
}

func peSectionForOffset(f *pe.File, off int64) string {
	for _, s := range f.Sections {
		start := int64(s.Offset)
		end := start + int64(s.Size)
		if off >= start && off < end {
			return strings.TrimRight(s.Name, "\x00")
		}
	}
	return "headers"
}

func peMachineName(m uint16) string {
	switch m {
	case 0x014c:
		return "I386"
	case 0x8664:
		return "AMD64"
	case 0x01c0:
		return "ARM"
	case 0xaa64:
		return "ARM64"
	}
	return fmt.Sprintf("0x%04x", m)
}

func peSubsystemName(s uint16) string {
	switch s {
	case 1:
		return "Native"
	case 2:
		return "Windows GUI"
	case 3:
		return "Windows Console"
	case 9:
		return "Windows CE"
	}
	return fmt.Sprintf("0x%04x", s)
}

func packerFromSection(name string) string {
	l := strings.ToLower(name)
	for _, p := range []struct {
		key  string
		name string
	}{
		{"upx", "UPX"},
		{"aspack", "ASPack"},
		{"adata", "ASPack"},
		{"themida", "Themida"},
		{"vmp", "VMProtect"},
		{"petite", "Petite"},
		{"mpress", "MPRESS"},
		{"enigma", "Enigma"},
	} {
		if strings.Contains(l, p.key) {
			return p.name
		}
	}
	return ""
}

func shannonEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}
	n := float64(len(b))
	var e float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		e -= p * math.Log2(p)
	}
	return math.Round(e*100) / 100
}

func isMZ(b []byte) bool {
	return len(b) >= 2 && b[0] == 'M' && b[1] == 'Z'
}

func isELF(b []byte) bool {
	return len(b) >= 4 && b[0] == 0x7f && b[1] == 'E' && b[2] == 'L' && b[3] == 'F'
}

func isZIP(b []byte) bool {
	return len(b) >= 4 && b[0] == 'P' && b[1] == 'K' &&
		((b[2] == 3 && b[3] == 4) || (b[2] == 5 && b[3] == 6) || (b[2] == 7 && b[3] == 8))
}

func isASAR(name string, b []byte) bool {
	if strings.EqualFold(filepath.Ext(name), ".asar") {
		return true
	}
	// asar header: 前 16 字节是长度字段，随后是 JSON；"files" 是根键。
	if len(b) > 64 && binary.LittleEndian.Uint32(b[:4]) == 4 {
		head := b
		if len(head) > 4096 {
			head = head[:4096]
		}
		return bytes.Contains(head, []byte(`"files"`))
	}
	return false
}

var pdbPathRe = regexp.MustCompile(`(?i)[a-z]:\\[^\x00\r\n]{1,200}\.pdb`)
