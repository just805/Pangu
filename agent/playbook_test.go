package agent

import "testing"

func playbookStacks(pb []map[string]any) []string {
	out := make([]string, 0, len(pb))
	for _, m := range pb {
		if s, ok := m["stack"].(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func TestMatchTechPlaybooks(t *testing.T) {
	pb := matchTechPlaybooks([]string{"Spring Boot 3.2", "nginx/1.24"})
	if len(pb) != 2 {
		t.Fatalf("want 2 stacks, got %d: %v", len(pb), playbookStacks(pb))
	}
	if got := playbookStacks(pb); got[0] != "Spring Boot / Actuator" || got[1] != "Nginx" {
		t.Fatalf("unexpected stacks: %v", got)
	}
	for _, m := range pb {
		ts, _ := m["techniques"].([]string)
		if len(ts) == 0 {
			t.Fatalf("stack %v has no techniques", m["stack"])
		}
	}
}

func TestMatchTechPlaybooksCaseInsensitive(t *testing.T) {
	pb := matchTechPlaybooks([]string{"  REDIS  "})
	if len(pb) != 1 || playbookStacks(pb)[0] != "Redis" {
		t.Fatalf("case-insensitive match failed: %v", playbookStacks(pb))
	}
}

func TestMatchTechPlaybooksUnknownIgnored(t *testing.T) {
	if pb := matchTechPlaybooks([]string{"SomeUnknownStack", ""}); len(pb) != 0 {
		t.Fatalf("unknown tech should not match, got %v", playbookStacks(pb))
	}
	if pb := matchTechPlaybooks(nil); len(pb) != 0 {
		t.Fatalf("nil techs should yield no stacks, got %v", playbookStacks(pb))
	}
}

func TestMatchTechPlaybooksDedupAndCap(t *testing.T) {
	// 同一栈的多个指纹只出现一次；两者不会让栈数翻倍。
	pb := matchTechPlaybooks([]string{"mysql", "postgresql", "MYSQL"})
	if len(pb) != 1 || playbookStacks(pb)[0] != "MySQL / PostgreSQL" {
		t.Fatalf("same stack should dedup, got %v", playbookStacks(pb))
	}
	// 命中超过上限时只保留前 techPlaybookMaxStacks 个栈。
	many := []string{"spring", "nginx", "apache", "php", "tomcat", "redis", "mysql", "docker"}
	if pb := matchTechPlaybooks(many); len(pb) != techPlaybookMaxStacks {
		t.Fatalf("want cap %d, got %d: %v", techPlaybookMaxStacks, len(pb), playbookStacks(pb))
	}
}

func TestTechPlaybookNilWithoutAssets(t *testing.T) {
	if pb := (&ToolSet{}).techPlaybook(); pb != nil {
		t.Fatalf("ToolSet without asset store should yield nil, got %v", playbookStacks(pb))
	}
}
