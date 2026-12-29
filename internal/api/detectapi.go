package api

import (
	"encoding/json"
	"net/http"
	"strconv"

	"netsa/internal/detect"
	"netsa/internal/rulemgr"
)

// uebaStatus 返回 UEBA 实体基线统计、内置/托管全品类 Sigma AST 规则概览、
// EQL-Lite 跨事件时序关联规则列表与 OWASP API 安全覆盖清单。
func (s *Server) uebaStatus(w http.ResponseWriter, r *http.Request) {
	var summary detect.UEBASummary
	if s.Pipeline != nil && s.Pipeline.Behavior != nil {
		summary = s.Pipeline.Behavior.UEBASummary(30)
	}
	if summary.TopRisky == nil {
		summary.TopRisky = []detect.UEBAEntityView{}
	}
	managedMulti := []rulemgr.MultiItem{}
	if s.Rules != nil {
		if list := s.Rules.ListMulti(); len(list) > 0 {
			managedMulti = list
		}
	}
	builtinCount := len(detect.BuiltinMultiRules())
	writeJSON(w, map[string]any{
		"ueba":                summary,
		"multi_rules_builtin": builtinCount,
		"multi_rules_managed": managedMulti,
		"sequence_chains": []map[string]string{
			{"id": "seq-brute-success-lateral", "name": "爆破登录成功 -> 高危进程/横向移动", "window": "15m"},
			{"id": "seq-web-exploit-webshell", "name": "Web 漏洞利用 -> 植入 WebShell / Shell 派生", "window": "15m"},
			{"id": "seq-ai-inject-exfil", "name": "AI 提示词注入 -> 敏感凭证/PII 外泄", "window": "10m"},
			{"id": "seq-privesc-evasion", "name": "主机提权操作 -> 清除日志/停用安全防护", "window": "15m"},
			{"id": "seq-api-bola-exfil", "name": "API BOLA 越权遍历 -> 大体积响应外传", "window": "10m"},
		},
		"owasp_api_checks": []string{
			"API1 BOLA/IDOR 越权对象 ID 遍历",
			"API2 JWT alg:none / kid 注入 / jku·x5u SSRF",
			"API3 Mass Assignment 管理员字段与原型链注入",
			"API4 GraphQL 生产内省探测与超深嵌套 DoS",
			"API8 JSON NoSQL 操作符注入",
			"API9 OpenAPI / Swagger 文档公网裸奔暴露",
		},
	})
}

// rulesSigmaFull 支持导入全品类（Linux/Windows/K8s/Cloud/DNS/Firewall/Auth/AI/Web）
// 多字段布尔 AST + 排除条件的 Sigma YAML 规则。
func (s *Server) rulesSigmaFull(w http.ResponseWriter, r *http.Request) {
	if s.Rules == nil {
		writeError(w, http.StatusNotFound, "规则管理未启用")
		return
	}
	var f struct {
		YAML   string `json:"yaml"`
		Apply  bool   `json:"apply"`
		Shadow bool   `json:"shadow"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20)).Decode(&f); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	res, err := rulemgr.ConvertSigmaFull([]byte(f.YAML))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if f.Shadow {
		for i := range res.Rules {
			res.Rules[i].Shadow = true
		}
		for i := range res.MultiRules {
			res.MultiRules[i].Shadow = true
		}
	}
	applied := 0
	if f.Apply {
		if len(res.Rules) > 0 {
			n, err := s.Rules.ImportRules(res.Rules, "sigma", s.user(r))
			if err != nil {
				s.audit(r, "导入全品类 Sigma 规则", strconv.Itoa(len(res.Rules))+" 条 Web 规则", err)
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			applied += n
		}
		if len(res.MultiRules) > 0 {
			n, err := s.Rules.ImportMultiRules(res.MultiRules, "sigma-ast", s.user(r))
			if err != nil {
				s.audit(r, "导入全品类 Sigma 规则", strconv.Itoa(len(res.MultiRules))+" 条多字段规则", err)
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			applied += n
		}
		s.audit(r, "导入全品类 Sigma 规则", strconv.Itoa(applied)+" 条", nil)
	}
	writeJSON(w, map[string]any{
		"rules":       res.Rules,
		"multi_rules": res.MultiRules,
		"skipped":     res.Skipped,
		"applied":     applied,
	})
}

// rulesMultiDelete 删除一条托管的全品类多字段 Sigma AST 规则。
func (s *Server) rulesMultiDelete(w http.ResponseWriter, r *http.Request) {
	if s.Rules == nil {
		writeError(w, http.StatusNotFound, "规则管理未启用")
		return
	}
	id := r.PathValue("id")
	err := s.Rules.DeleteMulti(id)
	s.audit(r, "删除多字段 Sigma 规则", id, err)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}
