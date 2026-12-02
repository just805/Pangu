package server

import (
	"os"
	"strconv"
	"strings"
)

// 附件与逆向样本的上传大小上限统一从这里取，不再散落硬编码常量。
//
// 硬编码 512MB 的问题不是数值大小，而是它同时写死在「总量校验」「分片序号
// 上限」「前端提示」三处：调大总量后仍会被 64 片（64×16MB=1GB）或前端预检
// 挡回来。实际上限取决于数据盘容量，应当由部署方决定：
//
//	PANGU_MAX_UPLOAD_MB   单文件上传上限（MB，默认 2048）
//	PANGU_MAX_ANALYZE_MB  静态 triage 整块读入内存的上限（MB，默认 1024）
//
// 分片序号/合并上限一律由文件大小动态推导（见 chatChunkCount /
// reverseChunkCount），不再有固定的分片数天花板。
const (
	defaultMaxUploadBytes  int64 = 2048 << 20
	defaultMaxAnalyzeBytes int64 = 1024 << 20
	// envMaxUploadMBCap 只是防止手误写成天文数字（32 位溢出 / 磁盘必然写满），
	// 单位 MB，64 GiB。
	envMaxUploadMB = 64 * 1024
)

// maxReverseSampleBytes / maxChatAttachmentBytes 是两处历史命名，保留以兼容
// 现有调用与测试；它们与上传上限同源。
var (
	maxChatAttachmentBytes = maxUploadBytes()
	maxReverseSampleBytes  = maxUploadBytes()
)

// maxUploadBytes 返回单文件上传上限。环境变量非法或缺失时回落到默认值。
func maxUploadBytes() int64 {
	return envMB("PANGU_MAX_UPLOAD_MB", defaultMaxUploadBytes)
}

// maxAnalyzeBytes 返回静态 triage 的上限：分析需要把样本整块读进内存（ZIP 的
// 中央目录在文件尾），所以它比上传上限更保守，避免大样本直接读爆内存。
func maxAnalyzeBytes() int64 {
	return envMB("PANGU_MAX_ANALYZE_MB", defaultMaxAnalyzeBytes)
}

// envMB 解析「单位为 MB 的正整数」环境变量；非法值按默认值处理，超过
// envMaxUploadMB 的值被钳到上限。
func envMB(key string, def int64) int64 {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	mb, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || mb <= 0 {
		return def
	}
	if mb > envMaxUploadMB {
		mb = envMaxUploadMB
	}
	return mb << 20
}
