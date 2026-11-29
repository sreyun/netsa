package whitelist

import (
	"math/rand/v2"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.10":                "203.0.113.10",
		" 10.0.0.0/8 ":                "10.0.0.0/8",
		"10.1.2.3/8":                  "10.0.0.0/8", // 主机位清零
		"192.168.1.10-192.168.1.50":   "192.168.1.10-192.168.1.50",
		"192.168.1.10 - 192.168.1.50": "192.168.1.10-192.168.1.50",
		"192.168.1.10-50":             "192.168.1.10-192.168.1.50",
		"192.168.1.0-192.168.1.255":   "192.168.1.0/24", // 恰好对齐时写成网段
		"172.16.*.*":                  "172.16.0.0/16",
		"172.16.5.*":                  "172.16.5.0/24",
		"2001:db8::1":                 "2001:db8::1",
		"2001:DB8::/32":               "2001:db8::/32",
		"fc00::/7":                    "fc00::/7",
		"fe80::1%eth0":                "fe80::1",
		"2001:db8::1-2001:db8::ff":    "2001:db8::1-2001:db8::ff",
		"::ffff:198.51.100.7":         "198.51.100.7", // IPv4 映射地址按 IPv4 处理
		"::ffff:10.0.0.0/104":         "10.0.0.0/8",
		"10.255.255.0-11.0.0.255":     "10.255.255.0-11.0.0.255", // 跨 /8 边界但地址数不大
	} {
		r, err := Parse(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if r.String() != want {
			t.Errorf("%q → %s，应为 %s", in, r.String(), want)
		}
	}
	for _, bad := range []string{
		"", "abc", "10.0.0.300", "10.0.0.0/33", "10.0.0.1-", "10.0.0.50-10.0.0.1", "10.0.0.1-2001:db8::1",
		"10.*.0.1", "10.0.*", "*.*.*.*", "2001:db8::*",
		"0.0.0.0/0", "10.0.0.0/7", "::/0", "2000::/3", "1.0.0.0-9.0.0.0", // 范围过大
		"10.0.0.1-300",
	} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q 应报错", bad)
		}
	}
	if r, _ := Parse("10.0.0.0/8"); r.Size() != 1<<24 {
		t.Errorf("/8 地址数 %d", r.Size())
	}
	if r, _ := Parse("192.168.1.10-50"); r.Size() != 41 {
		t.Errorf("范围地址数 %d", r.Size())
	}
}

func TestManagerMatch(t *testing.T) {
	m, err := New([]string{"10.0.0.0/8", "203.0.113.10", "2001:db8::/32"}, "")
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]bool{
		"10.20.30.40": true, "11.0.0.1": false, "203.0.113.10": true, "203.0.113.11": false,
		"2001:db8::abcd": true, "2001:db9::1": false, "::ffff:10.1.1.1": true, "fe80::1%eth0": false, "bad": false, "": false,
	} {
		if got := m.Match(ip); got != want {
			t.Errorf("%s: %v，应为 %v", ip, got, want)
		}
	}
	if !m.Contains("10.9.9.9") || m.Contains("192.0.2.1") {
		t.Fatal("Contains")
	}
	list := m.List()
	if len(list) != 3 || list[0].Hits != 2 || list[0].Scope != "private" || list[1].Scope != "public" || list[2].Family != "ipv6" || list[0].Source != SourceConfig {
		t.Fatalf("命中统计与属性: %+v", list)
	}
	var nilM *Manager
	if nilM.Match("10.0.0.1") || nilM.Contains("10.0.0.1") || nilM.List() != nil || nilM.Flush() != nil {
		t.Fatal("nil 白名单不匹配任何地址")
	}
}

// 页面登记：立即生效、保存后重启仍在；重复、配置文件中的条目不能删除；命中统计随文件保存。
func TestManagerAddDelete(t *testing.T) {
	path := filepath.Join(t.TempDir(), "whitelist.json")
	m, err := New([]string{"198.51.100.0/24"}, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Add("192.0.2.1", "", "admin"); err == nil {
		t.Fatal("说明必填")
	}
	if _, err := m.Add("198.51.100.0/24", "重复", "admin"); err == nil || !strings.Contains(err.Error(), "配置文件") {
		t.Fatalf("与配置文件重复: %v", err)
	}
	e, err := m.Add("192.0.2.10-20", "合作方监控", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if e.Range != "192.0.2.10-192.0.2.20" || e.Size != 11 || e.Source != SourcePage || e.Creator != "admin" {
		t.Fatalf("登记: %+v", e)
	}
	if _, err := m.Add("192.0.2.10-192.0.2.20", "重复", "admin"); err == nil {
		t.Fatal("同一范围不能重复登记")
	}
	if !m.Match("192.0.2.15") || m.Match("192.0.2.21") || !m.Match("198.51.100.1") {
		t.Fatal("登记后立即生效")
	}
	if _, err := m.Delete(m.List()[0].ID); err == nil {
		t.Fatal("配置文件中的条目不能在页面删除")
	}
	if err := m.Flush(); err != nil {
		t.Fatal(err)
	}

	m2, err := New([]string{"198.51.100.0/24"}, path)
	if err != nil {
		t.Fatal(err)
	}
	list := m2.List()
	if len(list) != 2 || list[1].Value != "192.0.2.10-20" || list[1].Hits != 1 || list[0].Hits != 1 || list[1].LastHit.IsZero() {
		t.Fatalf("重启后: %+v", list)
	}
	if _, err := m2.Delete(list[1].ID); err != nil {
		t.Fatal(err)
	}
	if m2.Match("192.0.2.15") {
		t.Fatal("删除后恢复检测")
	}
	m3, _ := New(nil, path)
	if m3.Len() != 0 {
		t.Fatalf("删除已保存: %+v", m3.List())
	}
	if _, err := New([]string{"10.0.0.0/7"}, ""); err == nil {
		t.Fatal("配置文件中的无效条目应报错")
	}
}

// 重叠、嵌套的范围：二分查找的结果与逐条比较一致，并返回包含该地址的条目。
func TestIndexMatchesLinear(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	var items []*item
	for i := 0; i < 300; i++ {
		lo := rng.Uint32N(1 << 16)
		hi := lo + rng.Uint32N(1<<uint(rng.IntN(14)+1))
		r := Range{netip.AddrFrom4([4]byte{10, 0, byte(lo >> 8), byte(lo)}), netip.AddrFrom4([4]byte{10, byte(hi >> 16), byte(hi >> 8), byte(hi)})}
		if r.Lo.Compare(r.Hi) > 0 {
			continue
		}
		items = append(items, &item{r: r})
	}
	ix := buildIndex(items)
	for i := 0; i < 20000; i++ {
		x := rng.Uint32N(1 << 18)
		a := netip.AddrFrom4([4]byte{10, byte(x >> 16), byte(x >> 8), byte(x)})
		want := false
		for _, it := range items {
			if it.r.Contains(a) {
				want = true
				break
			}
		}
		got := ix.find(a)
		if (got != nil) != want || (got != nil && !got.r.Contains(a)) {
			t.Fatalf("%s: 二分查找 %v，逐条比较 %v", a, got != nil, want)
		}
	}
}

func BenchmarkMatch(b *testing.B) {
	var list []string
	for i := 0; i < 1000; i++ {
		list = append(list, netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}).String())
	}
	list = append(list, "10.0.0.0/8", "2001:db8::/32")
	m, _ := New(list, "")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		m.Contains("203.0.113.77")
	}
}
