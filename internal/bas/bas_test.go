package bas

import (
	"context"
	"testing"

	"netsa/internal/aigw"
	"netsa/internal/config"
	"netsa/internal/detect"
	"netsa/internal/shield"
)

func TestMicroBASRun(t *testing.T) {
	eng, err := detect.NewEngine("", 0)
	if err != nil {
		t.Fatal(err)
	}
	sh, _ := shield.New("")
	_ = sh.SetDefault("block", "test")
	on := true
	gw := aigw.New(config.AIGatewayConfig{
		Enabled:           true,
		Mode:              aigw.ModeRedact,
		BlockPromptInject: &on,
		BlockSecretLeak:   &on,
		RedactPII:         &on,
		BlockMCPDangerous: &on,
		SemanticEnabled:   &on,
	}, "", nil)

	rep := Run(context.Background(), eng, sh, gw)
	if rep.Total != 18 {
		t.Fatalf("期望 18 项自测向量，实际 %d", rep.Total)
	}
	if rep.Detected != 18 {
		for _, r := range rep.Results {
			if !r.Detected {
				t.Errorf("未检出向量 %s (%s): %s", r.ID, r.Name, r.Detail)
			}
		}
		t.Fatalf("期望 18/18 全检出，实际：%d/%d", rep.Detected, rep.Total)
	}
	if rep.Score < 85 || rep.Grade == "D" || rep.Grade == "E" {
		t.Fatalf("全量防护开启时评分偏低: score=%d grade=%s blocked=%d", rep.Score, rep.Grade, rep.Blocked)
	}
}
