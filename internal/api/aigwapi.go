package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"netsa/internal/aigw"
	"netsa/internal/archive"
)

// aigwGet 返回内联 AI 防火墙与 MCP 护栏的当前配置、实时遥测与最近处置记录（GET /api/aigw）。
func (s *Server) aigwGet(w http.ResponseWriter, r *http.Request) {
	if s.AIGateway == nil {
		writeJSON(w, map[string]any{
			"available": false,
			"settings":  aigw.Settings{Listen: "127.0.0.1:18090", Mode: aigw.ModeRedact, MaxRPM: 120, MaxSessionTurns: 8},
			"telemetry": aigw.Telemetry{},
			"recent":    []aigw.DecisionEvent{},
		})
		return
	}
	limit := clamp(qint(r, "limit", 60), 1, 200)
	writeJSON(w, map[string]any{
		"available": true,
		"settings":  s.AIGateway.Settings(),
		"telemetry": s.AIGateway.Telemetry(),
		"recent":    s.AIGateway.Recent(limit),
	})
}

// aigwUpdate 保存并热生效内联 AI 安全防火墙配置（PUT /api/aigw，仅管理员）。
func (s *Server) aigwUpdate(w http.ResponseWriter, r *http.Request) {
	if s.AIGateway == nil {
		writeError(w, http.StatusServiceUnavailable, "内联 AI 防火墙未初始化")
		return
	}
	var f aigw.Settings
	if !decodeForm(w, r, &f) {
		return
	}
	actor := actorOf(r)
	saved, err := s.AIGateway.Apply(f, actor)
	s.audit(r, "更新内联 AI 防火墙配置", "enabled="+strconv.FormatBool(f.Enabled)+" mode="+f.Mode+" listen="+f.Listen, err)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, map[string]any{
		"ok":        true,
		"settings":  saved,
		"telemetry": s.AIGateway.Telemetry(),
	})
}

// aiuseSessionsArchive 查询 PostgreSQL 归档库中的长期留存 AI 推理 / MCP 会话（GET /api/aiuse/sessions/archive）。
func (s *Server) aiuseSessionsArchive(w http.ResponseWriter, r *http.Request) {
	if s.Archive == nil {
		writeJSON(w, map[string]any{
			"archived": false,
			"message":  "未启用 PostgreSQL 归档库（当前 AI 推理会话已自动滚动留存于状态目录 ai-sessions.jsonl）",
			"sessions": []archive.AISessionRecord{},
			"total":    0,
		})
		return
	}
	q := r.URL.Query()
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	f := archive.AISessionFilter{
		From:     qtime(q.Get("from")),
		To:       qtime(q.Get("to")),
		Provider: strings.TrimSpace(q.Get("provider")),
		Model:    strings.TrimSpace(q.Get("model")),
		Risk:     strings.TrimSpace(q.Get("risk")),
		Q:        strings.TrimSpace(q.Get("q")),
		Limit:    clamp(qint(r, "limit", 100), 1, 500),
		Offset:   clamp(qint(r, "offset", 0), 0, 1<<20),
	}
	list, total, err := s.Archive.QueryAISessions(ctx, f)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeJSON(w, map[string]any{
		"archived": true,
		"sessions": list,
		"total":    total,
	})
}
