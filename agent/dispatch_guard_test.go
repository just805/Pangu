package agent

import (
	"testing"

	"github.com/just805/pangu/db"
)

func TestDispatchPrerequisiteError(t *testing.T) {
	parents := []*db.Node{{ID: 1, Kind: db.KindFact}}
	cases := []struct {
		name     string
		summary  string
		parents  []*db.Node
		requires []int64
		want     bool
	}{
		{"利用类无前置应拒绝", "对登录接口 sqlmap --dump 拖库", nil, nil, true},
		{"getshell 无前置应拒绝", "利用上传点 getshell", nil, nil, true},
		{"利用类带事实锚点放行", "利用 .env 泄露的凭据 --dump 用户表", parents, nil, false},
		{"利用类带前置意图放行", "利用上传点 getshell", nil, []int64{9}, false},
		{"只读扫描不受影响", "用 sqlmap --batch 只读探测登录接口", nil, nil, false},
		{"目录扫描不受影响", "用 ffuf 跑目录发现", nil, nil, false},
	}
	for _, c := range cases {
		got := dispatchPrerequisiteError(c.summary, c.parents, c.requires) != ""
		if got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}
