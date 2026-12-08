package server

import "net/http"

// registerTaskRoutes 注册任务域路由：任务 CRUD/控制、分类、模板、周期调度、
// 开放 API 凭证、归档、授权范围/目标/约束、逆向样本与工作区。
//
// 纯搬移自 Handler()，注册顺序与原实现一致。
func (s *Server) registerTaskRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/tasks", s.listTasks)
	mux.HandleFunc("POST /api/tasks", s.createTask)
	mux.HandleFunc("GET /api/task-categories", s.pgListTaskCategories)
	mux.HandleFunc("POST /api/task-categories", s.pgCreateTaskCategory)
	mux.HandleFunc("PATCH /api/task-categories/{id}", s.pgRenameTaskCategory)
	mux.HandleFunc("DELETE /api/task-categories/{id}", s.pgDeleteTaskCategory)
	mux.HandleFunc("POST /api/tasks/category/batch", s.updateTasksCategoryBatch)
	mux.HandleFunc("GET /api/task-templates", s.pgListTaskTemplates)
	mux.HandleFunc("POST /api/task-templates", s.pgCreateTaskTemplate)
	mux.HandleFunc("PATCH /api/task-templates/{id}", s.pgUpdateTaskTemplate)
	mux.HandleFunc("DELETE /api/task-templates/{id}", s.pgDeleteTaskTemplate)
	// 周期任务调度（M-06）：只新建侦察类任务；不触发复测。
	mux.HandleFunc("GET /api/schedules", s.listSchedules)
	mux.HandleFunc("POST /api/schedules", s.createSchedule)
	mux.HandleFunc("PATCH /api/schedules/{id}", s.updateSchedule)
	mux.HandleFunc("DELETE /api/schedules/{id}", s.deleteSchedule)
	mux.HandleFunc("POST /api/schedules/{id}/run", s.runScheduleNow)
	// 开放 API 凭证（M-12）：同一管理员账号下的程序化凭证，不是多用户。
	mux.HandleFunc("GET /api/api-keys", s.listAPIKeys)
	mux.HandleFunc("POST /api/api-keys", s.createAPIKey)
	mux.HandleFunc("DELETE /api/api-keys/{id}", s.deleteAPIKey)
	mux.HandleFunc("GET /api/tasks/{id}", s.getTask)
	mux.HandleFunc("PATCH /api/tasks/{id}", s.updateTaskMetadata)
	mux.HandleFunc("PATCH /api/tasks/{id}/category", s.updateTaskCategory)
	// 任务级资产拦截/允许规则
	mux.HandleFunc("GET /api/tasks/{id}/intercept-rules", s.taskInterceptListRules)
	mux.HandleFunc("POST /api/tasks/{id}/intercept-rules", s.taskInterceptCreateRule)
	mux.HandleFunc("PUT /api/tasks/{id}/intercept-rules/{rid}", s.taskInterceptUpdateRule)
	mux.HandleFunc("DELETE /api/tasks/{id}/intercept-rules/{rid}", s.taskInterceptDeleteRule)
	mux.HandleFunc("POST /api/tasks/{id}/intercept-rules/{rid}/toggle", s.taskInterceptToggleRule)
	// 保持项清除清单（P0）：登记 / 查询 / 状态流转（不执行删除）。
	mux.HandleFunc("GET /api/tasks/{id}/persistence", s.listPersistence)
	mux.HandleFunc("POST /api/tasks/{id}/persistence", s.createPersistence)
	mux.HandleFunc("PATCH /api/tasks/{id}/persistence/{pid}", s.updatePersistence)
	mux.HandleFunc("POST /api/tasks/control/batch", s.controlTasksBatch)
	mux.HandleFunc("GET /api/task-archives", s.listTaskArchives)
	mux.HandleFunc("GET /api/task-archives/{id}", s.getTaskArchive)
	mux.HandleFunc("POST /api/tasks/{id}/archive", s.queueTaskArchive)
	mux.HandleFunc("POST /api/tasks/archive/batch", s.queueTaskArchivesBatch)
	mux.HandleFunc("POST /api/task-archives/{id}/restore", s.queueTaskArchiveRestore)
	mux.HandleFunc("POST /api/task-archives/restore/batch", s.restoreTaskArchivesBatch)
	mux.HandleFunc("DELETE /api/task-archives/{id}", s.queueTaskArchiveDelete)
	mux.HandleFunc("POST /api/task-archives/delete/batch", s.deleteTaskArchivesBatch)
	mux.HandleFunc("GET /api/tasks/{id}/coverage", s.taskCoverage)
	mux.HandleFunc("GET /api/tasks/{id}/planner-situation", s.plannerSituation)
	mux.HandleFunc("GET /api/tasks/{id}/retest-candidates", s.taskRetestCandidates) // 批量复测候选+最新复测状态（v0.4.27）
	mux.HandleFunc("GET /api/tasks/{id}/coverage-graph", s.taskCoverageGraph)
	mux.HandleFunc("GET /api/tasks/{id}/attack-chain", s.taskAttackChain)
	mux.HandleFunc("POST /api/tasks/{id}/reverse/samples", s.reverseUpload)
	mux.HandleFunc("GET /api/tasks/{id}/reverse/samples", s.reverseList)
	mux.HandleFunc("GET /api/tasks/{id}/reverse/samples/{sid}", s.reverseGet)
	mux.HandleFunc("POST /api/tasks/{id}/reverse/samples/{sid}/analyze", s.reverseAnalyze)
	mux.HandleFunc("DELETE /api/tasks/{id}/reverse/samples/{sid}", s.reverseDelete)
	mux.HandleFunc("GET /api/tasks/{id}/reverse/samples/{sid}/download", s.reverseDownload)
	mux.HandleFunc("POST /api/tasks/{id}/reverse/samples/{sid}/decompile", s.reverseDecompile)
	mux.HandleFunc("GET /api/tasks/{id}/reverse/samples/{sid}/decompiled", s.reverseDecompiled)
	mux.HandleFunc("GET /api/tasks/{id}/reverse/samples/{sid}/decompiled/file", s.reverseDecompiledFile)
	// 沙箱受控执行（动态分析）：断网 + 资源受限 + 超时，异步执行后前端轮询样本状态。
	mux.HandleFunc("POST /api/tasks/{id}/reverse/samples/{sid}/sandbox", s.reverseSandboxRun)
	// 沙箱产物下载（标准输出/轨迹/运行期落盘文件），path 为产物目录内相对路径。
	mux.HandleFunc("GET /api/tasks/{id}/reverse/samples/{sid}/sandbox/artifact", s.reverseSandboxArtifact)
	// 大样本分片上传（Cloudflare 单请求体限制的场景）。
	mux.HandleFunc("POST /api/tasks/{id}/reverse/uploads", s.reverseChunkInit)
	mux.HandleFunc("PUT /api/tasks/{id}/reverse/uploads/{uid}/chunks/{index}", s.reverseChunkPut)
	mux.HandleFunc("POST /api/tasks/{id}/reverse/uploads/{uid}/complete", s.reverseChunkComplete)
	mux.HandleFunc("DELETE /api/tasks/{id}/reverse/uploads/{uid}", s.reverseChunkDelete)
	mux.HandleFunc("GET /api/tasks/{id}/asset-refs", s.taskAssetRefs)
	mux.HandleFunc("POST /api/tasks/{id}/assets", s.attachTaskAssets)
	mux.HandleFunc("DELETE /api/tasks/{id}/assets/{assetID}", s.detachTaskAsset)
	mux.HandleFunc("GET /api/tasks/{id}/intent-assets", s.taskIntentAssets)

	// 工作空间文件管理器（针对 workDir）
	mux.HandleFunc("GET /api/workspace/list", s.wsList)
	mux.HandleFunc("GET /api/workspace/read", s.wsRead)
	mux.HandleFunc("POST /api/workspace/write", s.wsWrite)
	mux.HandleFunc("POST /api/workspace/mkdir", s.wsMkdir)
	mux.HandleFunc("DELETE /api/workspace/delete", s.wsDelete)
	mux.HandleFunc("GET /api/workspace/download", s.wsDownload)
	mux.HandleFunc("POST /api/workspace/upload", s.wsUpload)
	mux.HandleFunc("GET /api/tasks/{id}/scope", s.taskScopeList)
	mux.HandleFunc("POST /api/tasks/{id}/scope", s.taskScopeAdd)
	mux.HandleFunc("DELETE /api/tasks/{id}/scope/{sid}", s.taskScopeDelete)
	mux.HandleFunc("GET /api/tasks/{id}/goals", s.listGoals)                       // 目标管理:列出本任务全部目标
	mux.HandleFunc("POST /api/tasks/{id}/goals", s.addGoal)                        // 目标管理:人工新增目标(复活任务)
	mux.HandleFunc("PATCH /api/tasks/{id}/goals/{gid}", s.editGoal)                // 目标管理:修改目标(复活任务)
	mux.HandleFunc("DELETE /api/tasks/{id}/goals/{gid}", s.deleteGoal)             // 目标管理:硬删除目标(不复活)
	mux.HandleFunc("GET /api/tasks/{id}/constraints", s.listConstraints)           // 约束管理:列出本任务操作约束
	mux.HandleFunc("POST /api/tasks/{id}/constraints", s.addConstraint)            // 约束管理:新增约束(不通知 planner)
	mux.HandleFunc("PATCH /api/tasks/{id}/constraints/{cid}", s.editConstraint)    // 约束管理:修改约束
	mux.HandleFunc("DELETE /api/tasks/{id}/constraints/{cid}", s.deleteConstraint) // 约束管理:删除约束
	mux.HandleFunc("POST /api/tasks/{id}/control", s.control)
	mux.HandleFunc("POST /api/tasks/{id}/autopilot", s.taskAutopilot) // 一键自主推进（开关 + 可选恢复）
	mux.HandleFunc("PUT /api/tasks/{id}/llm", s.updateTaskLLMProfiles)
	mux.HandleFunc("GET /api/tasks/{id}/llm/resolution", s.taskLLMResolutionHandler)
	mux.HandleFunc("POST /api/tasks/{id}/intents/{iid}/control", s.controlIntent)
	mux.HandleFunc("POST /api/tasks/{id}/intents/{iid}/messages", s.sendWorkerMessage)
	mux.HandleFunc("POST /api/tasks/{id}/intents/{iid}/rerun", s.rerunIntent)    // 重跑单条 blocked/exhausted/stopped 意图
	mux.HandleFunc("POST /api/tasks/{id}/intents/rerun-blocked", s.rerunBlocked) // 批量重跑本任务全部 blocked 意图
	mux.HandleFunc("POST /api/active", s.setActive)
}
