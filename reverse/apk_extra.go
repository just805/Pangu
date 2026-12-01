package reverse

// APK 深度静态解析：dex 字符串表与 APK Signing Block v2/v3。
// dex 里的字符串在 ZIP 中是压缩的，按原始字节扫描看不到——不解压就会漏掉
// 全部 URL/域名/密钥线索。这里只做确定性的结构解析，绝不执行样本、不联网。

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxDexFiles     = 4
	maxDexBytes     = 32 << 20
	maxDexStrings   = 200_000
	maxDexStringLen = 512
	maxDexTextBytes = 8 << 20
)

// dexStrings 解压 classes*.dex 并抽取字符串表，按行拼接成文本供规则扫描。
// 返回文本与去重后的字符串数量。
func dexStrings(zr *zip.Reader) (string, int) {
	var sb strings.Builder
	seen := map[string]struct{}{}
	total := 0
	files := 0
	for _, f := range zr.File {
		name := strings.ToLower(f.Name)
		if !strings.HasPrefix(name, "classes") || !strings.HasSuffix(name, ".dex") {
			continue
		}
		if files >= maxDexFiles || sb.Len() >= maxDexTextBytes {
			break
		}
		files++
		raw := readZipFile(zr, f.Name, maxDexBytes)
		if len(raw) == 0 {
			continue
		}
		for _, s := range parseDexStrings(raw) {
			if _, ok := seen[s]; ok {
				continue
			}
			seen[s] = struct{}{}
			sb.WriteString(s)
			sb.WriteByte('\n')
			total++
			if total >= maxDexStrings || sb.Len() >= maxDexTextBytes {
				break
			}
		}
	}
	return sb.String(), total
}

// parseDexStrings 读 dex 的 string_ids 表，逐条解 uleb128 长度 + MUTF-8 内容。
func parseDexStrings(raw []byte) []string {
	if len(raw) < 0x70 || string(raw[0:4]) != "dex\n" {
		return nil
	}
	size := binary.LittleEndian.Uint32(raw[0x38:])
	off := binary.LittleEndian.Uint32(raw[0x3C:])
	if size == 0 || size > maxDexStrings || off < 0x70 || int(off)+int(size)*4 > len(raw) {
		return nil
	}
	out := make([]string, 0, size)
	for i := uint32(0); i < size; i++ {
		p := int(off) + int(i)*4
		start := binary.LittleEndian.Uint32(raw[p:])
		if int(start) >= len(raw) {
			continue
		}
		_, n := readUleb128(raw[start:])
		if n == 0 {
			continue
		}
		s, _ := readMUTF8(raw[int(start)+n:], maxDexStringLen)
		if len(s) >= 4 {
			out = append(out, s)
		}
	}
	return out
}

// readUleb128 解析一个 uleb128，返回值与消耗字节数（0 表示非法）。
func readUleb128(b []byte) (uint32, int) {
	var v uint32
	var shift uint
	for i := 0; i < len(b) && i < 5; i++ {
		c := b[i]
		v |= uint32(c&0x7f) << shift
		if c&0x80 == 0 {
			return v, i + 1
		}
		shift += 7
	}
	return 0, 0
}

// readMUTF8 读取到 NUL 结尾的 MUTF-8 字符串；编码的 NUL（0xC0 0x80）替换为空格，
// 非法 UTF-8 序列丢弃，避免污染后续正则扫描。
func readMUTF8(b []byte, max int) (string, int) {
	var sb strings.Builder
	i := 0
	for i < len(b) && i < max {
		c := b[i]
		if c == 0 {
			break
		}
		if c == 0xC0 && i+1 < len(b) && b[i+1] == 0x80 {
			sb.WriteByte(' ')
			i += 2
			continue
		}
		sb.WriteByte(c)
		i++
	}
	s := sb.String()
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "")
	}
	return s, i
}

// ───────────────────────── APK Signing Block v2/v3 ─────────────────────────

const (
	apkSigMagic = "APK Sig Block 42"
	sigSchemeV2 = 0x7109871a
	sigSchemeV3 = 0xf05368c0
)

// apkSignatureInfo 解析 APK Signing Block 的 v2/v3 签名，取首张证书做指纹与
// 主体摘要；返回签名与命中的方案列表。证书 DER 存在但 x509 解析失败时仍返回
// SHA-256 指纹（不伪造主体）。v1 由调用方回退到 META-INF 证书。
func apkSignatureInfo(data []byte) (*Signature, []string) {
	eocd := findEOCD(data)
	if eocd < 0 {
		return nil, nil
	}
	cdOff := int(binary.LittleEndian.Uint32(data[eocd+16:]))
	if cdOff < 32 || cdOff > len(data) {
		return nil, nil
	}
	if string(data[cdOff-16:cdOff]) != apkSigMagic {
		return nil, nil
	}
	blockSize := binary.LittleEndian.Uint64(data[cdOff-24:])
	if blockSize < 24 || blockSize > uint64(cdOff-8) {
		return nil, nil
	}
	blockStart := cdOff - 8 - int(blockSize)
	if blockStart < 0 || blockStart+8 > len(data) {
		return nil, nil
	}

	// 块内是 id-value 对：uint64 长度 + uint32 id + value。
	var v2, v3 []byte
	p := blockStart + 8
	pairsEnd := cdOff - 24
	for p+12 <= pairsEnd {
		ln := binary.LittleEndian.Uint64(data[p:])
		if ln < 4 || ln > uint64(pairsEnd-p-8) {
			break
		}
		id := binary.LittleEndian.Uint32(data[p+8:])
		val := data[p+12 : p+8+int(ln)]
		switch id {
		case sigSchemeV2:
			v2 = val
		case sigSchemeV3:
			v3 = val
		}
		p += 8 + int(ln)
	}

	var schemes []string
	if v3 != nil {
		schemes = append(schemes, "v3")
	}
	if v2 != nil {
		schemes = append(schemes, "v2")
	}

	// v2/v3 的 signers→signer→signedData 前两个字段结构一致，优先 v3。
	var cert []byte
	if v3 != nil {
		cert = apkSignerCert(v3)
	}
	if cert == nil && v2 != nil {
		cert = apkSignerCert(v2)
	}
	if cert == nil {
		return nil, schemes
	}
	sig := signatureFromDER(cert)
	if sig != nil {
		sig.Schemes = schemes
	}
	return sig, schemes
}

// findEOCD 从尾部向前找 ZIP 的 End of Central Directory 记录。
func findEOCD(data []byte) int {
	if len(data) < 22 {
		return -1
	}
	start := len(data) - 22
	lo := start - 65535
	if lo < 0 {
		lo = 0
	}
	for i := start; i >= lo; i-- {
		if binary.LittleEndian.Uint32(data[i:]) == 0x06054b50 {
			return i
		}
	}
	return -1
}

// apkSignerCert 从 signers 序列中取第一个签名者的首张证书 DER。
// v2/v3 的 signed_data 都以 digests、certificates 开头，故同一路径可复用。
func apkSignerCert(v []byte) []byte {
	signers, _, ok := readLenPrefixed(v)
	if !ok {
		return nil
	}
	signer, _, ok := readLenPrefixed(signers)
	if !ok {
		return nil
	}
	signedData, _, ok := readLenPrefixed(signer)
	if !ok {
		return nil
	}
	if _, rest, ok := readLenPrefixed(signedData); ok { // 跳过 digests 序列
		if certs, _, ok := readLenPrefixed(rest); ok {
			if cert, _, ok := readLenPrefixed(certs); ok && len(cert) > 0 {
				return cert
			}
		}
	}
	return nil
}

// readLenPrefixed 读一个 uint32 小端长度前缀的片段。
func readLenPrefixed(b []byte) (val, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := int(binary.LittleEndian.Uint32(b))
	if n < 0 || n > len(b)-4 {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// signatureFromDER 摘要证书主体/自签/过期与 SHA-256 指纹（不做信任链校验）。
func signatureFromDER(der []byte) *Signature {
	sum := sha256.Sum256(der)
	sig := &Signature{SHA256: hex.EncodeToString(sum[:])}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return sig
	}
	sig.SelfSigned = bytes.Equal(cert.RawIssuer, cert.RawSubject)
	sig.Expired = time.Now().After(cert.NotAfter)
	sig.Signers = []string{truncate(cert.Subject.String(), 160)}
	return sig
}

// ───────────────────── 合并 dex 扫描结果 ─────────────────────

// mergeAPKDexFindings 把 dex 字符串扫描结果并入 meta，返回新增凭据候选。
// 注意：这些候选的 Offset 是拼接文本内偏移，不是文件偏移，只作为线索位置。
func mergeAPKDexFindings(text string, m *Meta) []Secret {
	if text == "" {
		return nil
	}
	secrets, interesting, urls, domains, count := extractSecrets([]byte(text))
	m.StringCount += count
	m.URLs = appendUniqueStrings(m.URLs, urls, maxURLs)
	m.Domains = appendUniqueStrings(m.Domains, domains, maxDomains)
	m.StringsTop = appendUniqueStrings(m.StringsTop, interesting, maxInterestingText)
	return secrets
}

// appendUniqueStrings 去重追加，并受上限约束。
func appendUniqueStrings(dst, src []string, max int) []string {
	if len(src) == 0 {
		return dst
	}
	seen := make(map[string]struct{}, len(dst)+len(src))
	for _, v := range dst {
		seen[v] = struct{}{}
	}
	for _, v := range src {
		if max > 0 && len(dst) >= max {
			break
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		dst = append(dst, v)
	}
	return dst
}

// mergeSecretLists 按「规则+命中值」去重合并，并按置信度重排。
func mergeSecretLists(base, extra []Secret) []Secret {
	if len(extra) == 0 {
		return base
	}
	seen := make(map[string]struct{}, len(base)+len(extra))
	for _, s := range base {
		seen[s.Rule+"\x00"+s.Match] = struct{}{}
	}
	for _, s := range extra {
		if len(base) >= maxSecrets {
			break
		}
		key := s.Rule + "\x00" + s.Match
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		base = append(base, s)
	}
	sort.SliceStable(base, func(i, j int) bool {
		if base[i].Confidence != base[j].Confidence {
			return base[i].Confidence > base[j].Confidence
		}
		return base[i].Offset < base[j].Offset
	})
	return base
}
