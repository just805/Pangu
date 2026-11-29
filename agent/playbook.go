package agent

import (
	"sort"
	"strings"
)

// ═══ 技术栈 playbook（上下文增强）═══
//
// 规划者每轮都能看到资产指纹里的 technologies，但指纹到「下一步打什么」之间
// 仍靠模型自由发挥——常见表现是按通用清单堆扫描，而不是针对已知组件打。
// 这里给每个常见技术栈一组结构化手法（不是模糊提示，也不是向量检索）：
// 命中资产技术栈才注入，最多 4 个栈 × 4 条手法，避免把态势撑爆。
//
// 原则：
//   - 只列「有明确入口/版本对应关系」的手法，不做破坏性利用；
//   - 手法是提示不是保证：版本不对、入口不存在时仍以实测为准；
//   - 关键词匹配大小写不敏感，命中任一关键词即纳入该栈。

type techPlaybookEntry struct {
	Name       string
	Keywords   []string
	Techniques []string
}

var techPlaybooks = []techPlaybookEntry{
	{
		Name:     "Spring Boot / Actuator",
		Keywords: []string{"spring", "actuator"},
		Techniques: []string{
			"先探 /actuator、/actuator/env、/actuator/heapdump；heapdump 里搜 spring.datasource 连接串与密钥",
			"/actuator/gateway/routes + POST 路由可测 SpEL 注入（CVE-2022-22947）；spring.cloud.function.routing-expression 头测 CVE-2022-22963",
			"从错误页/依赖文件推断 Log4j2、Jackson、Fastjson 版本，命中再打反序列化，不盲打",
			"/actuator/refresh、/actuator/restart 可写时先确认影响面，再决定是否触发",
		},
	},
	{
		Name:     "Nginx",
		Keywords: []string{"nginx"},
		Techniques: []string{
			"alias 结尾缺 / 时测路径穿越：/static../、/..%2f，对比 200/403 并留 baseline",
			"测 X-Accel-Redirect 指向内部 location，绕过前端鉴权读受保护资源",
			"重复斜杠与 %00 绕过 location 匹配；检查 /nginx_status、*.conf.bak",
			"反代场景测 SSRF：让上游请求 127.0.0.1/内网段，观察响应差异",
		},
	},
	{
		Name:     "Apache HTTP Server",
		Keywords: []string{"apache", "httpd"},
		Techniques: []string{
			"mod_cgi/mod_cgid 路径穿越（CVE-2021-41773/42013）：/cgi-bin/.%2e/.%2e/etc/passwd",
			"检查 /server-status、.htaccess/.htpasswd 泄露",
			"ProxyPass 路径测 SSRF 到内网/云元数据地址，先只读验证",
			"版本从 404/错误页指纹识别，再匹配 CVE，不按版本号直接打利用链",
		},
	},
	{
		Name:     "PHP / Laravel / ThinkPHP",
		Keywords: []string{"php", "laravel", "thinkphp"},
		Techniques: []string{
			"ThinkPHP 先测 invokefunction/call_user_func_array 指纹与调试模式",
			"Laravel 检查 .env、/storage/logs/laravel.log、APP_KEY 泄露后的反序列化面",
			"暴露面：phpinfo.php、adminer.php、phpmyadmin、备份 .sql/.zip",
			"文件包含/上传先用无害 txt 验证解析边界，再决定是否升级为可执行",
		},
	},
	{
		Name:     "Tomcat",
		Keywords: []string{"tomcat"},
		Techniques: []string{
			"/manager/html 弱口令（tomcat/tomcat、admin/admin）→ 部署 WAR",
			"AJP Ghostcat（CVE-2020-1938）读 WEB-INF/web.xml，先确认 8009 可达",
			"版本从 404/错误页特征识别再匹配 CVE，避免盲打",
			"检查示例应用、/host-manager、备份 war 与配置文件",
		},
	},
	{
		Name:     "Redis",
		Keywords: []string{"redis"},
		Techniques: []string{
			"未授权先 INFO、CONFIG GET dir；确认可写再评估主从复制 RCE",
			"写定时任务/SSH key 属破坏性验证：仅在授权窗口内做并立即清理",
			"弱口令先试 requirepass；注意 rename-command 会让常见命令不可用",
			"从应用配置/heapdump 拿连接串优先于爆破",
		},
	},
	{
		Name:     "MySQL / PostgreSQL",
		Keywords: []string{"mysql", "postgres", "postgresql"},
		Techniques: []string{
			"先 SELECT current_user/version 确认权限，再决定能否 FILE/COPY PROGRAM",
			"MySQL --os-shell 需要 FILE 权限与可写目录；PostgreSQL 需超级用户",
			"连接串优先从 .env、配置文件、heapdump 获取，爆破放最后",
			"弱口令命中后先只读枚举库表，避免破坏数据",
		},
	},
	{
		Name:     "Docker / Kubernetes",
		Keywords: []string{"docker", "kubernetes", "k8s", "kubelet"},
		Techniques: []string{
			"2375/2376 Docker API 未授权：docker -H tcp://... ps",
			"10250 kubelet /pods、/run 未授权；6443 测匿名 API",
			"应用容器内检查 /var/run/docker.sock 是否挂载（CI/WebShell 场景）",
			"云元数据 169.254.169.254 优先只读拿身份，再评估横向",
		},
	},
	{
		Name:     "Jenkins",
		Keywords: []string{"jenkins"},
		Techniques: []string{
			"/script Groovy 控制台未授权；/computer/(master)/script",
			"凭据页 /credentials/ 与构建参数注入到 shell step",
			"匿名读 /asynchPeople/、任务配置与历史构建日志",
			"先确认权限边界，再决定是否执行命令（避免破坏构建）",
		},
	},
	{
		Name:     "Grafana",
		Keywords: []string{"grafana"},
		Techniques: []string{
			"CVE-2021-43798 任意文件读：/public/plugins/alertlist/../../../../../../etc/passwd",
			"默认 admin/admin；/api/datasources 泄露数据源凭据",
			"仪表盘/快照里的查询语句可能暴露内部地址与库名",
			"版本从 /api/health 读取后再匹配 CVE",
		},
	},
	{
		Name:     "WordPress",
		Keywords: []string{"wordpress", "wp-content"},
		Techniques: []string{
			"/wp-json/wp/v2/users 枚举用户；/xmlrpc.php 可放大口令尝试",
			"插件/主题版本从 readme.txt 读，匹配 CVE 后再利用",
			"wp-content/uploads 可写时测 PHP 解析；检查备份与 debug.log",
			"弱口令命中后先只读后台，避免改内容",
		},
	},
	{
		Name:     "Java 中间件（Shiro/WebLogic/Fastjson/Log4j）",
		Keywords: []string{"shiro", "weblogic", "jboss", "fastjson", "log4j", "struts"},
		Techniques: []string{
			"Shiro rememberMe 默认 key：先测 deleteMe 回显，再验证反序列化",
			"WebLogic console 弱口令 + T3/IIOP 反序列化；先确认端口与版本",
			"Fastjson @type 用 DNSLog 外带探测，不做破坏性利用",
			"Log4j2 ${jndi:ldap://...} 在 UA/Referer/X-Api-Version 等头都试",
		},
	},
	{
		Name:     "Elasticsearch",
		Keywords: []string{"elasticsearch", "opensearch"},
		Techniques: []string{
			"9200/_cat/indices、/_search?q=* 未授权数据读取",
			"/_nodes、/_snapshot 泄露路径与版本；先只读再评估 CVE",
			"检查 Kibana 5601 未授权与 saved objects 泄露",
			"写入类操作仅在授权窗口内做，避免破坏索引",
		},
	},
	{
		Name:     "GitLab",
		Keywords: []string{"gitlab"},
		Techniques: []string{
			"/api/v4/version 识别版本；/users/sign_up 是否开放注册",
			"公开项目 /-/raw/ 读 .gitlab-ci.yml 与变量配置",
			"CVE-2021-22205 ExifTool RCE 需版本命中，先只读验证",
			"检查 /explore、公开 snippet 与 CI 日志中的凭据",
		},
	},
	{
		Name:     "IIS / ASP.NET",
		Keywords: []string{"iis", "asp.net", "aspnet"},
		Techniques: []string{
			"短文件名 ~1 枚举；.asa/.config/web.config 直读",
			"WebDAV PROPFIND/PUT 写文件；检查 /aspnet_client/",
			"MS15-034 Range 头溢出先只读验证，不直接打崩",
			"版本从 Server 头/错误页识别后再匹配 CVE",
		},
	},
	{
		Name:     "Node.js / Express",
		Keywords: []string{"node", "express", "next.js", "nextjs"},
		Techniques: []string{
			"原型链污染：__proto__/constructor[prototype] 在 JSON body 与 query 都试",
			"NODE_ENV=development 错误页栈泄露源码路径与依赖版本",
			"从 package.json/sourcemap 推断依赖版本，命中已知 RCE 再打",
			"检查 /graphql 内省与调试端口（9229）是否暴露",
		},
	},
}

const (
	techPlaybookMaxStacks     = 4
	techPlaybookMaxTechniques = 4
)

// matchTechPlaybooks 把技术栈指纹映射成结构化手法清单。techs 可含任意大小写与
// 厂商前后缀（如 "Spring Boot 3.2"），命中即纳入；同一栈只出现一次。
func matchTechPlaybooks(techs []string) []map[string]any {
	lowered := make([]string, 0, len(techs))
	for _, t := range techs {
		if v := strings.ToLower(strings.TrimSpace(t)); v != "" {
			lowered = append(lowered, v)
		}
	}
	out := make([]map[string]any, 0, techPlaybookMaxStacks)
	for _, pb := range techPlaybooks {
		if len(out) >= techPlaybookMaxStacks {
			break
		}
		matched := false
		for _, kw := range pb.Keywords {
			for _, tech := range lowered {
				if strings.Contains(tech, kw) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			continue
		}
		techniques := pb.Techniques
		if len(techniques) > techPlaybookMaxTechniques {
			techniques = techniques[:techPlaybookMaxTechniques]
		}
		out = append(out, map[string]any{"stack": pb.Name, "techniques": techniques})
	}
	return out
}

// techPlaybook 从本任务资产指纹（http_service / app 的 technologies）提取技术栈，
// 匹配成结构化手法清单。无资产、无指纹或未命中任何栈时返回 nil（调用方省略字段）。
func (t *ToolSet) techPlaybook() []map[string]any {
	if t.as == nil || t.taskID <= 0 {
		return nil
	}
	seen := map[string]bool{}
	for _, typ := range []string{"http_service", "app"} {
		rows, err := t.as.QueryByTask(t.taskID, typ, 300, 0)
		if err != nil {
			continue
		}
		for _, a := range rows {
			for _, tg := range a.Technologies {
				if s := strings.TrimSpace(tg); s != "" {
					seen[s] = true
				}
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	techs := make([]string, 0, len(seen))
	for s := range seen {
		techs = append(techs, s)
	}
	sort.Strings(techs) // 稳定输入顺序，输出去重与截断才可复现
	return matchTechPlaybooks(techs)
}
