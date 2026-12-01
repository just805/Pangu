package reverse

// 深度 triage 解析的单元测试：AXML（AndroidManifest）、WebAssembly 导入导出、
// Mach-O 识别、PKCS#7 证书提取。全部用内存构造的字节流，不依赖外部样本。

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"math/big"
	"strings"
	"testing"
	"time"
)

// ───────── AXML 构造辅助 ─────────

func axmlChunk(typ uint16, headerSize int, body []byte) []byte {
	b := make([]byte, headerSize)
	binary.LittleEndian.PutUint16(b[0:], typ)
	binary.LittleEndian.PutUint16(b[2:], uint16(headerSize))
	binary.LittleEndian.PutUint32(b[4:], uint32(headerSize+len(body)))
	return append(b, body...)
}

func axmlPool(strs []string) []byte {
	var data []byte
	offsets := make([]uint32, len(strs))
	for i, s := range strs {
		offsets[i] = uint32(len(data))
		data = append(data, byte(len(s)))
		data = append(data, s...)
		data = append(data, 0)
	}
	const headerSize = 28
	stringsStart := headerSize + 4*len(strs)
	total := headerSize + 4*len(strs) + len(data)
	b := make([]byte, headerSize)
	binary.LittleEndian.PutUint16(b[0:], 0x0001)
	binary.LittleEndian.PutUint16(b[2:], headerSize)
	binary.LittleEndian.PutUint32(b[4:], uint32(total))
	binary.LittleEndian.PutUint32(b[8:], uint32(len(strs))) // stringCount
	binary.LittleEndian.PutUint32(b[12:], 0)                // styleCount
	binary.LittleEndian.PutUint32(b[16:], 0x100)            // flags: UTF-8
	binary.LittleEndian.PutUint32(b[20:], uint32(stringsStart))
	binary.LittleEndian.PutUint32(b[24:], 0) // stylesStart
	for _, o := range offsets {
		var tmp [4]byte
		binary.LittleEndian.PutUint32(tmp[:], o)
		b = append(b, tmp[:]...)
	}
	return append(b, data...)
}

// axmlStart 构造 start-element：attrs 每项为 {属性名索引, 字符串值索引}。
func axmlStart(nameIdx uint32, attrs [][2]uint32) []byte {
	body := make([]byte, 20+20*len(attrs))
	binary.LittleEndian.PutUint32(body[4:], nameIdx)
	binary.LittleEndian.PutUint16(body[8:], 20) // attributeStart
	binary.LittleEndian.PutUint16(body[10:], 20)
	binary.LittleEndian.PutUint16(body[12:], uint16(len(attrs)))
	for i, a := range attrs {
		p := 20 + i*20
		binary.LittleEndian.PutUint32(body[p:], 0xffffffff) // ns
		binary.LittleEndian.PutUint32(body[p+4:], a[0])     // name
		binary.LittleEndian.PutUint32(body[p+8:], 0xffffffff)
		binary.LittleEndian.PutUint16(body[p+12:], 8) // typedValue.size
		body[p+15] = 0x03                             // TYPE_STRING
		binary.LittleEndian.PutUint32(body[p+16:], a[1])
	}
	return axmlChunk(0x0102, 16, body)
}

func axmlEnd(nameIdx uint32) []byte {
	body := make([]byte, 8)
	binary.LittleEndian.PutUint32(body[0:], 0xffffffff) // ns
	binary.LittleEndian.PutUint32(body[4:], nameIdx)
	return axmlChunk(0x0103, 16, body)
}

func axmlDoc(parts ...[]byte) []byte {
	var body []byte
	for _, p := range parts {
		body = append(body, p...)
	}
	return axmlChunk(0x0003, 8, body)
}

func TestParseAndroidManifest(t *testing.T) {
	strs := []string{
		"package", "com.example.app",
		"uses-permission", "android.permission.CAMERA",
		"name",
		"activity", "com.example.Main",
		"uses-sdk", "minSdkVersion", "21", "targetSdkVersion", "33",
		"exported", "true",
		"application", "debuggable",
		"manifest",
	}
	idx := func(s string) uint32 {
		for i, v := range strs {
			if v == s {
				return uint32(i)
			}
		}
		t.Fatalf("string %q not in pool", s)
		return 0
	}
	raw := axmlDoc(
		axmlPool(strs),
		axmlStart(idx("manifest"), [][2]uint32{{idx("package"), idx("com.example.app")}}),
		axmlStart(idx("uses-permission"), [][2]uint32{{idx("name"), idx("android.permission.CAMERA")}}),
		axmlEnd(idx("uses-permission")),
		axmlStart(idx("uses-sdk"), [][2]uint32{
			{idx("minSdkVersion"), idx("21")}, {idx("targetSdkVersion"), idx("33")},
		}),
		axmlEnd(idx("uses-sdk")),
		axmlStart(idx("application"), [][2]uint32{{idx("debuggable"), idx("true")}}),
		axmlStart(idx("activity"), [][2]uint32{
			{idx("name"), idx("com.example.Main")}, {idx("exported"), idx("true")},
		}),
		axmlEnd(idx("activity")),
		axmlEnd(idx("application")),
		axmlEnd(idx("manifest")),
	)
	am := parseAndroidManifest(raw)
	if am == nil {
		t.Fatal("manifest not parsed")
	}
	if am.Package != "com.example.app" {
		t.Fatalf("package=%q", am.Package)
	}
	if len(am.Permissions) != 1 || am.Permissions[0] != "android.permission.CAMERA" {
		t.Fatalf("permissions=%v", am.Permissions)
	}
	if am.MinSDK != "21" || am.TargetSDK != "33" {
		t.Fatalf("sdk min=%q target=%q", am.MinSDK, am.TargetSDK)
	}
	if !am.Debuggable {
		t.Fatal("debuggable 未识别")
	}
	if len(am.Components) != 1 || !strings.Contains(am.Components[0], "com.example.Main") {
		t.Fatalf("components=%v", am.Components)
	}
}

// ───────── WebAssembly ─────────

func uleb(n int) []byte {
	var out []byte
	for {
		b := byte(n & 0x7f)
		n >>= 7
		if n != 0 {
			out = append(out, b|0x80)
			continue
		}
		return append(out, b)
	}
}

func wasmSection(id byte, body []byte) []byte {
	return append(append([]byte{id}, uleb(len(body))...), body...)
}

func TestFillWASM(t *testing.T) {
	var imp []byte
	imp = append(imp, uleb(1)...) // 一个导入
	name := func(s string) []byte { return append(uleb(len(s)), []byte(s)...) }
	imp = append(imp, name("env")...)
	imp = append(imp, name("log")...)
	imp = append(imp, 0x00, 0x00) // kind=func, typeidx=0

	var exp []byte
	exp = append(exp, uleb(1)...)
	exp = append(exp, name("main")...)
	exp = append(exp, 0x00, 0x01) // kind=func, idx=1

	data := append([]byte{0x00, 'a', 's', 'm'}, 1, 0, 0, 0)
	data = append(data, wasmSection(2, imp)...)
	data = append(data, wasmSection(7, exp)...)

	var m Meta
	if kind := fillWASM(data, &m); kind != "wasm" {
		t.Fatalf("kind=%q", kind)
	}
	if len(m.Imports) != 1 || m.Imports[0].DLL != "env" || m.Imports[0].Funcs[0] != "log" {
		t.Fatalf("imports=%+v", m.Imports)
	}
	if len(m.Exports) != 1 || m.Exports[0] != "main" {
		t.Fatalf("exports=%+v", m.Exports)
	}
	if len(m.Sections) < 2 {
		t.Fatalf("sections=%+v", m.Sections)
	}
}

// ───────── Mach-O 识别 ─────────

func TestIsMachO(t *testing.T) {
	be := func(magic, n uint32) []byte {
		b := make([]byte, 8)
		binary.BigEndian.PutUint32(b[:4], magic)
		binary.BigEndian.PutUint32(b[4:], n)
		return b
	}
	if !isMachO(be(0xfeedface, 0)) {
		t.Fatal("thin 32-bit Mach-O 未识别")
	}
	if !isMachO(be(0xcffaedfe, 0)) {
		t.Fatal("thin 64-bit Mach-O 未识别")
	}
	if !isMachO(be(0xcafebabe, 2)) {
		t.Fatal("fat Mach-O 未识别")
	}
	// Java class：0xCAFEBABE + minor/major（major 远大于合理架构数）。
	if isMachO(be(0xcafebabe, 52)) {
		t.Fatal("Java class 被误判为 Mach-O")
	}
}

// ───────── PKCS#7 证书提取 ─────────

func derTLV(tag byte, parts ...[]byte) []byte {
	var body []byte
	for _, p := range parts {
		body = append(body, p...)
	}
	l := len(body)
	var lb []byte
	if l < 0x80 {
		lb = []byte{byte(l)}
	} else {
		var tmp []byte
		for n := l; n > 0; n >>= 8 {
			tmp = append([]byte{byte(n & 0xff)}, tmp...)
		}
		lb = append([]byte{0x80 | byte(len(tmp))}, tmp...)
	}
	return append(append([]byte{tag}, lb...), body...)
}

func TestParsePKCS7Certs(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pangu-test", Organization: []string{"Pangu"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	oidSignedData, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2})
	oidData, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1})
	signedData := derTLV(0x30,
		derTLV(0x02, []byte{1}), // version
		derTLV(0x31),            // digestAlgorithms (空 SET)
		derTLV(0x30, oidData),   // encapContentInfo
		derTLV(0xa0, der),       // certificates [0] IMPLICIT
		derTLV(0x31),            // signerInfos (空 SET)
	)
	blob := derTLV(0x30, oidSignedData, derTLV(0xa0, signedData))

	sig := parsePKCS7Certs(blob)
	if sig == nil {
		t.Fatal("证书未解析出来")
	}
	if len(sig.Signers) != 1 || !strings.Contains(sig.Signers[0], "pangu-test") {
		t.Fatalf("signers=%v", sig.Signers)
	}
	if !sig.SelfSigned {
		t.Fatal("自签证书未标记")
	}
	if sig.Expired {
		t.Fatal("有效期内证书被误判过期")
	}
	if sig.SHA256 == "" {
		t.Fatal("证书 SHA-256 指纹缺失")
	}
}

// ───────── Manifest 安全字段 ─────────

// testAttr 是构造 typed 属性的最小描述（dtype 0x03=字符串，0x01=资源引用）。
type testAttr struct {
	name  uint32
	dtype byte
	data  uint32
}

func axmlStartTyped(nameIdx uint32, attrs []testAttr) []byte {
	body := make([]byte, 20+20*len(attrs))
	binary.LittleEndian.PutUint32(body[4:], nameIdx)
	binary.LittleEndian.PutUint16(body[8:], 20)
	binary.LittleEndian.PutUint16(body[10:], 20)
	binary.LittleEndian.PutUint16(body[12:], uint16(len(attrs)))
	for i, a := range attrs {
		p := 20 + i*20
		binary.LittleEndian.PutUint32(body[p:], 0xffffffff)
		binary.LittleEndian.PutUint32(body[p+4:], a.name)
		binary.LittleEndian.PutUint32(body[p+8:], 0xffffffff)
		binary.LittleEndian.PutUint16(body[p+12:], 8)
		body[p+15] = a.dtype
		binary.LittleEndian.PutUint32(body[p+16:], a.data)
	}
	return axmlChunk(0x0102, 16, body)
}

func TestParseAndroidManifestSecurityFlags(t *testing.T) {
	strs := []string{
		"manifest", "package", "com.example.app", "sharedUserId", "com.example.shared",
		"application", "allowBackup", "false",
		"networkSecurityConfig",
		"provider", "name", "com.example.Provider", "authorities", "com.example.docs;com.example.files",
		"intent-filter", "action", "android.intent.action.VIEW",
		"data", "scheme", "https", "activity", "com.example.Main",
	}
	idx := func(s string) uint32 {
		for i, v := range strs {
			if v == s {
				return uint32(i)
			}
		}
		t.Fatalf("string %q not in pool", s)
		return 0
	}
	raw := axmlDoc(
		axmlPool(strs),
		axmlStartTyped(idx("manifest"), []testAttr{
			{idx("package"), 0x03, idx("com.example.app")},
			{idx("sharedUserId"), 0x03, idx("com.example.shared")},
		}),
		axmlStartTyped(idx("application"), []testAttr{
			{idx("allowBackup"), 0x03, idx("false")},
			{idx("networkSecurityConfig"), 0x01, 0x7f0e0000},
		}),
		axmlStartTyped(idx("provider"), []testAttr{
			{idx("name"), 0x03, idx("com.example.Provider")},
			{idx("authorities"), 0x03, idx("com.example.docs;com.example.files")},
		}),
		axmlEnd(idx("provider")),
		axmlStartTyped(idx("activity"), []testAttr{{idx("name"), 0x03, idx("com.example.Main")}}),
		axmlStartTyped(idx("intent-filter"), nil),
		axmlStartTyped(idx("action"), []testAttr{{idx("name"), 0x03, idx("android.intent.action.VIEW")}}),
		axmlEnd(idx("action")),
		axmlStartTyped(idx("data"), []testAttr{{idx("scheme"), 0x03, idx("https")}}),
		axmlEnd(idx("data")),
		axmlEnd(idx("intent-filter")),
		axmlEnd(idx("activity")),
		axmlEnd(idx("application")),
		axmlEnd(idx("manifest")),
	)
	am := parseAndroidManifest(raw)
	if am == nil {
		t.Fatal("manifest not parsed")
	}
	if am.SharedUserID != "com.example.shared" {
		t.Fatalf("shared_user_id=%q", am.SharedUserID)
	}
	if am.AllowBackup != "false" {
		t.Fatalf("allowBackup=%q", am.AllowBackup)
	}
	if am.NetworkSecurityConfig != "@0x7f0e0000" {
		t.Fatalf("networkSecurityConfig=%q", am.NetworkSecurityConfig)
	}
	if len(am.Authorities) != 2 || am.Authorities[0] != "com.example.docs" || am.Authorities[1] != "com.example.files" {
		t.Fatalf("authorities=%v", am.Authorities)
	}
	if len(am.Actions) != 1 || am.Actions[0] != "android.intent.action.VIEW" {
		t.Fatalf("actions=%v", am.Actions)
	}
	if len(am.DataSchemes) != 1 || am.DataSchemes[0] != "https" {
		t.Fatalf("data schemes=%v", am.DataSchemes)
	}
}

// ───────── dex 字符串表 ─────────

// buildDex 构造最小 dex：头部 + string_ids 表 + string_data。
func buildDex(vals []string) []byte {
	const idsOff = 0x70
	dataOff := idsOff + 4*len(vals)
	var data []byte
	ids := make([]uint32, len(vals))
	for i, s := range vals {
		ids[i] = uint32(dataOff + len(data))
		data = append(data, uleb(len(s))...)
		data = append(data, s...)
		data = append(data, 0)
	}
	b := make([]byte, dataOff)
	copy(b, "dex\n035\x00")
	binary.LittleEndian.PutUint32(b[0x38:], uint32(len(vals)))
	binary.LittleEndian.PutUint32(b[0x3C:], idsOff)
	for i, id := range ids {
		binary.LittleEndian.PutUint32(b[idsOff+4*i:], id)
	}
	return append(b, data...)
}

func TestParseDexStrings(t *testing.T) {
	want := []string{
		"https://api.example.com/v1/login",
		"AKIAABCDEFGHIJKLMNOP",
		"com.example.MainActivity",
		"password=hunter2secret",
	}
	got := parseDexStrings(buildDex(want))
	if len(got) != len(want) {
		t.Fatalf("strings=%v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("strings[%d]=%q want %q", i, got[i], want[i])
		}
	}
}

// ───────── APK Signing Block v2 ─────────

// lp 给片段加 uint32 长度前缀。
func lp(b []byte) []byte {
	out := make([]byte, 4+len(b))
	binary.LittleEndian.PutUint32(out, uint32(len(b)))
	copy(out[4:], b)
	return out
}

// buildAPKSigBlock 合成带 v2 签名的 Signing Block + EOCD。
func buildAPKSigBlock(certDER []byte) []byte {
	signedData := append(lp(lp(nil)), lp(lp(certDER))...) // digests 序列 + certificates 序列
	signer := append(lp(signedData), lp(nil)...)          // signed_data + signatures
	signer = append(signer, lp(nil)...)                   // public key
	value := lp(lp(signer))                               // signers 序列（含一个 signer）

	pair := make([]byte, 8+4+len(value))
	binary.LittleEndian.PutUint64(pair, uint64(4+len(value)))
	binary.LittleEndian.PutUint32(pair[8:], sigSchemeV2)
	copy(pair[12:], value)

	blockSize := uint64(len(pair) + 8 + 16)
	block := make([]byte, 8+len(pair)+8+16)
	binary.LittleEndian.PutUint64(block, blockSize)
	copy(block[8:], pair)
	binary.LittleEndian.PutUint64(block[8+len(pair):], blockSize)
	copy(block[8+len(pair)+8:], []byte(apkSigMagic))

	eocd := make([]byte, 22)
	binary.LittleEndian.PutUint32(eocd, 0x06054b50)
	binary.LittleEndian.PutUint32(eocd[16:], uint32(len(block)))
	return append(block, eocd...)
}

func TestAPKSignatureInfo(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "pangu-apk", Organization: []string{"Pangu"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	sig, schemes := apkSignatureInfo(buildAPKSigBlock(der))
	if sig == nil {
		t.Fatal("v2 签名未解析出来")
	}
	if len(schemes) != 1 || schemes[0] != "v2" {
		t.Fatalf("schemes=%v", schemes)
	}
	if len(sig.Signers) != 1 || !strings.Contains(sig.Signers[0], "pangu-apk") {
		t.Fatalf("signers=%v", sig.Signers)
	}
	if !sig.SelfSigned {
		t.Fatal("自签证书未标记")
	}
	if sig.SHA256 == "" || len(sig.SHA256) != 64 {
		t.Fatalf("sha256=%q", sig.SHA256)
	}
	if len(sig.Schemes) != 1 || sig.Schemes[0] != "v2" {
		t.Fatalf("signature schemes=%v", sig.Schemes)
	}
}
