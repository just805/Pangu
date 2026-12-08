package db

import "testing"

// 保持项状态机迁移约束：非法跳步必须被拒绝，避免绕过清除/复核。
func TestPersistenceTransitionAllowed(t *testing.T) {
	cases := []struct {
		from, to string
		want     bool
	}{
		{PersistencePending, PersistenceCleaned, true},
		{PersistencePending, PersistenceWaived, true},
		{PersistencePending, PersistenceVerified, false}, // 不能跳过清除直接验证
		{PersistenceCleaned, PersistenceVerified, true},
		{PersistenceCleaned, PersistencePending, true}, // 复核失败回滚
		{PersistenceCleaned, PersistenceWaived, true},
		{PersistenceVerified, PersistencePending, false}, // 终态
		{PersistenceWaived, PersistenceCleaned, false},   // 终态
	}
	for _, c := range cases {
		if got := persistenceTransitionAllowed(c.from, c.to); got != c.want {
			t.Errorf("transition %s→%s = %v, want %v", c.from, c.to, got, c.want)
		}
	}
}
