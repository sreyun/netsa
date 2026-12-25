package store

import (
	"path/filepath"
	"testing"
	"time"

	"netsa/internal/model"
)

func TestSurfaceFindingDisposalAndAssessmentLinkage(t *testing.T) {
	s := New(1000, 1000, 100, 24*time.Hour)
	now := time.Now().Add(-10 * time.Minute)

	// 1. 构造一个严重级敏感资源暴露 + 一个严重级服务暴露（Redis 6379）
	s.Record(&model.Event{
		Time: now, Kind: model.KindWeb, SrcIP: "203.0.113.10", Host: "app.example.com",
		Method: "GET", URI: "/.env", Status: 200, Bytes: 512,
	}, nil)
	s.Record(&model.Event{
		Time: now, Kind: model.KindFirewall, SrcIP: "203.0.113.11", DstIP: "10.0.0.8",
		DstPort: 6379, Proto: "tcp", Action: model.ActionAllow, Reach: model.ReachYes,
	}, nil)

	ovBefore := s.Overview()
	if ovBefore.Findings < 2 || ovBefore.SurfaceScore == 0 {
		t.Fatalf("初始应有风险发现且攻击面风险指数 > 0: findings=%d score=%d", ovBefore.Findings, ovBefore.SurfaceScore)
	}
	asBefore := s.Assess(Visibility{ParseRate: 1})
	if asBefore.Score > 59 {
		t.Fatalf("存在严重暴露面时总评应受一票否决限制 <= 59，实际 %d", asBefore.Score)
	}

	// 2. 在攻击面处置全部待处置发现（标记已修复）
	sr := s.Surface()
	if len(sr.Findings) < 2 {
		t.Fatalf("期望至少 2 项待处置发现，实际 %d", len(sr.Findings))
	}
	res, err := s.ReviewAllFindings("", model.SevInfo, "alice", FindingReviewUpdate{Status: FindingFixed, Note: "已删除 .env 并关闭 6379 公网放行"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Updated < 2 || res.FindingsPending != 0 || res.FindingsDismissed < 2 || res.SurfaceScore != 0 {
		t.Fatalf("全部处置后应归零: %+v", res)
	}

	ovAfter := s.Overview()
	if ovAfter.Findings != 0 || ovAfter.FindingsDismissed < 2 || ovAfter.SurfaceScore != 0 {
		t.Fatalf("大屏攻击面指标应同步归零: findings=%d dismissed=%d score=%d", ovAfter.Findings, ovAfter.FindingsDismissed, ovAfter.SurfaceScore)
	}
	asAfter := s.Assess(Visibility{ParseRate: 1})
	if asAfter.Score <= asBefore.Score {
		t.Fatalf("处置暴露面后安全评估分应上升: before=%d after=%d", asBefore.Score, asAfter.Score)
	}
	srAfter := s.Surface()
	if len(srAfter.Findings) != 0 || len(srAfter.DismissedFindings) < 2 {
		t.Fatalf("Surface 列表应迁移到 dismissed_findings: open=%d dis=%d", len(srAfter.Findings), len(srAfter.DismissedFindings))
	}

	// 3. 恢复其中一条，验证大屏与评估分回升风险
	firstID := srAfter.DismissedFindings[0].ID
	resRestore, err := s.ReviewFindings([]string{firstID}, "alice", FindingReviewUpdate{Status: ""})
	if err != nil {
		t.Fatal(err)
	}
	if resRestore.FindingsPending != 1 || resRestore.SurfaceScore == 0 {
		t.Fatalf("恢复后应重新计入风险: %+v", resRestore)
	}

	// 4. 验证已修复项在修复时间 1 分钟后再次观测到新事件会自动重开，而风险接受项不会重开
	envID := "sens:app.example.com /.env"
	if _, err := s.ReviewFindings([]string{envID}, "alice", FindingReviewUpdate{Status: FindingFixed, Note: "已清理"}); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(5 * time.Minute)
	s.Record(&model.Event{
		Time: future, Kind: model.KindWeb, SrcIP: "203.0.113.12", Host: "app.example.com",
		Method: "GET", URI: "/.env", Status: 200, Bytes: 512,
	}, nil)
	if f := s.surf.Findings[envID]; f == nil || f.Status != "" {
		t.Fatalf("标记已修复后再次观测到新事件应自动重开: %+v", f)
	}

	// 风险接受项不会因新命中自动重开
	if _, err := s.ReviewFindings([]string{envID}, "alice", FindingReviewUpdate{Status: FindingAccepted, Note: "测试环境接受"}); err != nil {
		t.Fatal(err)
	}
	s.Record(&model.Event{
		Time: future.Add(5 * time.Minute), Kind: model.KindWeb, SrcIP: "203.0.113.13", Host: "app.example.com",
		Method: "GET", URI: "/.env", Status: 200, Bytes: 512,
	}, nil)
	if f := s.surf.Findings[envID]; f == nil || f.Status != FindingAccepted {
		t.Fatalf("风险接受项不应自动重开: %+v", f)
	}
}

func TestDisposeCompromisedAndJournalPersistence(t *testing.T) {
	dir := t.TempDir()
	snap := filepath.Join(dir, "state.json.gz")
	jpath := snap + ".journal"

	s := New(1000, 1000, 100, 24*time.Hour)
	if _, err := s.OpenIncidentJournal(jpath); err != nil {
		t.Fatal(err)
	}
	defer s.CloseJournal()

	now := time.Now().Add(-2 * time.Minute)
	// 记录一条有证据的 Web 攻击成功（产生疑似失陷资产 + 未关闭事件 + 疑似成功计数）
	s.Record(&model.Event{
		Time: now, Kind: model.KindWeb, SrcIP: "203.0.113.55", Host: "web.example.com",
		Method: "POST", URI: "/cmd.jsp", Status: 200, Bytes: 800,
	}, []model.Hit{{
		RuleID: "rce-exec", Name: "命令执行", Category: "命令/代码执行", Severity: model.SevCritical,
		Phase: model.PhaseExploit, Result: model.ResultSuccess, Proven: true, Evidence: "POST /cmd.jsp",
	}})
	if err := s.Save(snap); err != nil {
		t.Fatal(err)
	}

	if len(s.CompromisedAssets()) != 1 {
		t.Fatalf("应有 1 个疑似失陷资产，实际 %d", len(s.CompromisedAssets()))
	}
	// 在安全评估页一键处置该失陷资产并联动关闭事件（写入 WAL，不触发新快照）
	res, err := s.DisposeCompromised("web.example.com/cmd.jsp", "web", FindingFixed, "已清理 WebShell 并封禁攻击源", "secops", true)
	if err != nil {
		t.Fatal(err)
	}
	if res.FindingsUpdated != 1 || res.Compromised != 0 || res.SuccessPending != 0 || len(res.Incidents) != 1 {
		t.Fatalf("失陷资产处置联动结果不符: %+v", res)
	}
	s.CloseJournal()

	// 模拟进程崩溃重启：加载旧快照 + 重放 WAL，验证处置状态与失陷归零均完整保留
	s2 := New(1000, 1000, 100, 24*time.Hour)
	if err := s2.Load(snap); err != nil {
		t.Fatal(err)
	}
	replayed, err := s2.OpenIncidentJournal(jpath)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.CloseJournal()
	if replayed == 0 {
		t.Fatal("应从预写日志重放风险发现与事件处置记录")
	}
	if len(s2.CompromisedAssets()) != 0 || s2.Overview().Findings != 0 || s2.Overview().Totals.Success != 0 {
		t.Fatalf("重启重放后失陷与风险发现应保持已消减: comp=%d findings=%d succ=%d",
			len(s2.CompromisedAssets()), s2.Overview().Findings, s2.Overview().Totals.Success)
	}
}
