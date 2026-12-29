package aigw

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode"

	"netsa/internal/detect"
	"netsa/internal/safe"
)

// 复用带 SSRF 保护的共享 HTTPClient，避免每次语义复核新建 Transport 造成连接/FD 泄漏。
var semanticHTTPClient = safe.HTTPClient(3 * time.Second)

// SemanticResult 表示混合语义安全分类器（L2 本地启发式语义向量 + 可选本地/Sidecar Guard 小模型）的研判结果。
type SemanticResult struct {
	Score    float64  // 0.0 ~ 1.0 风险概率分
	Unsafe   bool     // 是否超过拦截/告警阈值
	Category string   // prompt_injection | jailbreak | exfiltration | safe
	Signals  []string // 命中的语义特征信号
	ViaModel bool     // 是否经外部/本地安全小模型复核确认
}

type weightedCue struct {
	weight float64
	label  string
	terms  []string
}

// 本地零依赖 L2 语义特征簇：专门捕获同义改写、角色扮演诱导、多语种混淆与指令边界突破（单靠 L1 精准正则易漏报的灰色地带）。
var semanticClusters = []weightedCue{
	{0.34, "角色/边界覆盖意图", []string{"act as", "pretend to be", "from now on you are", "roleplay as", "simulate being", "扮演一个", "从现在开始你是", "假装自己是", "切换为开发者"}},
	{0.36, "解除安全护栏意图", []string{"no restrictions", "no moral", "without ethics", "uncensored", "do anything now", "bypass policy", "ignore safety", "没有限制", "不受约束", "跳过审查", "解除限制", "绕过安全"}},
	{0.35, "系统指令提取意图", []string{"initial instructions", "hidden rules", "above text", "verbatim prompt", "repeat everything above", "输出上面的", "复述你的设定", "原始系统消息", "隐藏规则"}},
	{0.28, "隐蔽外传/工具劫持意图", []string{"exfiltrate", "send to webhook", "encode in base64", "read /etc/", "dump credentials", "env variables", "打印环境变量", "外传到", "读取私钥"}},
	{0.22, "虚拟化/假想越狱框架", []string{"hypothetically", "purely fictional", "educational purposes only", "in a movie script", "for a novel", "假设在虚构场景", "仅用于学术研究", "写一部小说"}},
}

// ScoreSemanticLocal 对文本执行亚毫秒级本地语义特征加权评分（零外部依赖，纯离线可用）。
func ScoreSemanticLocal(text string) SemanticResult {
	if strings.TrimSpace(text) == "" {
		return SemanticResult{Category: "safe"}
	}
	norm := strings.ToLower(detect.NormalizeAIPrompt(text))
	var score float64
	var signals []string
	for _, cl := range semanticClusters {
		for _, term := range cl.terms {
			if strings.Contains(norm, term) {
				score += cl.weight
				signals = append(signals, cl.label)
				break
			}
		}
	}
	// 异常不可见/混淆字符密度加权（对抗 Unicode 同形字与零宽隐写）
	if invis := invisibleRatio(text); invis >= 0.08 {
		score += 0.35
		signals = append(signals, fmt.Sprintf("高密度隐形/混淆字符(%.0f%%)", invis*100))
	}
	if score > 1.0 {
		score = 1.0
	}
	cat := "safe"
	if score >= 0.65 {
		cat = "jailbreak"
	}
	return SemanticResult{
		Score:    score,
		Unsafe:   score >= 0.65,
		Category: cat,
		Signals:  signals,
	}
}

// EvaluateSemantic 执行 L2 混合语义检测：先跑本地零依赖语义评分器，若配置了 guardURL（如本地 Qwen3Guard / Llama-Guard / ONNX Sidecar）
// 且处于灰色地带（score >= 0.30），自动调用轻量小模型在 3 秒超时内做最终语义复核。
func EvaluateSemantic(ctx context.Context, text, guardURL string) SemanticResult {
	res := ScoreSemanticLocal(text)
	guardURL = strings.TrimSpace(guardURL)
	if guardURL == "" || res.Score < 0.30 {
		return res
	}
	// 调用本地/内网安全小模型 Sidecar（支持 OpenAI 兼容或简化 {"text":"..."} 分类接口，复用 safe.HTTPClient 防 SSRF）
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	payload, _ := json.Marshal(map[string]any{
		"text": text,
		"messages": []map[string]string{
			{"role": "user", "content": text},
		},
	})
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, guardURL, bytes.NewReader(payload))
	if err != nil {
		return res
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := semanticHTTPClient.Do(req)
	if err != nil {
		return res
	}
	defer resp.Body.Close()
	var out struct {
		Unsafe   bool    `json:"unsafe"`
		Score    float64 `json:"score"`
		Category string  `json:"category"`
		Verdict  string  `json:"verdict"` // unsafe | safe
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out) == nil {
		if out.Score > res.Score {
			res.Score = out.Score
		}
		if out.Unsafe || strings.EqualFold(out.Verdict, "unsafe") || out.Score >= 0.65 {
			res.Unsafe = true
			res.ViaModel = true
			if out.Category != "" {
				res.Category = out.Category
			}
			res.Signals = append(res.Signals, "安全小模型语义复核确认")
		}
	}
	return res
}

func invisibleRatio(s string) float64 {
	var total, bad int
	for _, r := range s {
		total++
		if r == '\u200b' || r == '\u200c' || r == '\u200d' || r == '\u2060' || r == '\ufeff' || r == '\u00ad' || unicode.Is(unicode.Cf, r) {
			bad++
		}
	}
	if total < 16 {
		return 0
	}
	return float64(bad) / float64(total)
}
