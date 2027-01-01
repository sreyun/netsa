package api

import (
	"bytes"
	"compress/gzip"
	"container/list"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---------------- 响应缓存 ----------------

// respCache 对聚合类只读接口做短时缓存：多个大屏同时刷新时只计算一次，避免重复遍历全部画像并占用状态库读锁。
// 同一个键的并发请求只有一个会真正计算，其余等待其结果（防止缓存击穿）。
//
// 容量用 LRU 控制：命中即前移，超限淘汰最久未使用的键。此前是「超过 1024 个键整体清空」，
// 带查询参数的接口（不同筛选条件、分页）很容易把键数推高，周期性地把缓存全部丢光，
// 大屏刷新会出现规律性的卡顿尖峰；LRU 只淘汰冷键，热键始终保留。
//
// 内存同样有上限：响应体总量不超过 maxBytes（超出时从最久未使用的一端淘汰），单个超过 maxEntry 的响应不缓存，
// 新建条目时顺带清掉末尾已过期的条目。只按键数限制时，过期的响应体一直留在内存里，查询串里多一个无关参数
// 就是一个新键，1024 个大响应可以占住 GB 级内存。
type respCache struct {
	mu       sync.Mutex
	order    *list.List               // 队首为最近使用
	items    map[string]*list.Element // 键 → 链表节点
	max      int
	maxBytes int64
	maxEntry int
	bytes    int64 // 缓存的响应体总字节数（rc.mu 保护）
	hits     atomic.Int64
	miss     atomic.Int64
}

type cacheEntry struct {
	key      string
	mu       sync.Mutex
	body     []byte
	gzipBody []byte // immutable compressed representation of this generation
	ctype    string
	expires  time.Time
	exp      atomic.Int64 // expires 的副本（UnixNano），清理过期条目时不必拿条目锁
	size     int64        // 计入 rc.bytes 的字节数（rc.mu 保护）
}

func newRespCache() *respCache {
	return &respCache{order: list.New(), items: map[string]*list.Element{}, max: 1024, maxBytes: 64 << 20, maxEntry: 4 << 20}
}

// removeLocked 移除一个条目并扣除它占用的字节（调用方持 rc.mu）。正在使用该条目的请求仍持有响应体的引用，不受影响。
func (rc *respCache) removeLocked(el *list.Element) {
	e := el.Value.(*cacheEntry)
	rc.order.Remove(el)
	delete(rc.items, e.key)
	rc.bytes -= e.size
	e.size = 0
}

// account 记录条目新的响应体大小，超出总量时从最久未使用的一端淘汰（不淘汰 keep）。
func (rc *respCache) account(e *cacheEntry, size int64) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if el := rc.items[e.key]; el == nil || el.Value.(*cacheEntry) != e {
		return // 计算期间已被淘汰：响应照常返回，不再计入
	}
	rc.bytes += size - e.size
	e.size = size
	for el := rc.order.Back(); el != nil && rc.bytes > rc.maxBytes; {
		prev := el.Prev()
		if el.Value.(*cacheEntry) != e {
			rc.removeLocked(el)
		}
		el = prev
	}
}

// entry 返回键对应的缓存条目（不存在则新建并淘汰最久未使用的键）。
func (rc *respCache) entry(key string) *cacheEntry {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if el, ok := rc.items[key]; ok {
		rc.order.MoveToFront(el)
		return el.Value.(*cacheEntry)
	}
	e := &cacheEntry{key: key}
	rc.items[key] = rc.order.PushFront(e)
	for rc.order.Len() > rc.max {
		back := rc.order.Back()
		if back == nil {
			break
		}
		rc.removeLocked(back)
	}
	// 从最久未使用的一端检查若干个条目，已过期的清掉，不让过期的响应体一直占着内存（每次新建键最多检查 16 个）
	now := time.Now().UnixNano()
	for el, n := rc.order.Back(), 0; el != nil && n < 16; n++ {
		prev := el.Prev()
		if c := el.Value.(*cacheEntry); c != e {
			if x := c.exp.Load(); x != 0 && x <= now {
				rc.removeLocked(el)
			}
		}
		el = prev
	}
	return e
}

// stats 返回当前条目数与命中 / 未命中次数（未命中即重新计算）。
func (rc *respCache) stats() (entries int, hits, misses int64) {
	rc.mu.Lock()
	entries = rc.order.Len()
	rc.mu.Unlock()
	return entries, rc.hits.Load(), rc.miss.Load()
}

type captureWriter struct {
	header http.Header
	buf    bytes.Buffer
	code   int
}

func (c *captureWriter) Header() http.Header         { return c.header }
func (c *captureWriter) Write(b []byte) (int, error) { return c.buf.Write(b) }
func (c *captureWriter) WriteHeader(code int)        { c.code = code }

// wrap 返回带缓存的处理器；只缓存 200 响应。
func (rc *respCache) wrap(ttl time.Duration, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.RawQuery)+len(r.URL.Path) > 4096 || r.Context().Err() != nil {
			h(w, r)
			return
		}
		// Keep users, roles and authentication methods isolated. Do not put
		// credentials or the session cookie into the key.
		key := r.URL.EscapedPath() + "?" + r.URL.RawQuery
		if sess := sessionOf(r); sess != nil {
			key = strconv.Quote(sess.User) + ":" + strconv.Quote(sess.Role) + ":" + strconv.Quote(sess.Via) + ":" + key
		}
		e := rc.entry(key)
		_, negotiated := w.(*gzipWriter)
		body, ctype, compressed, failed := rc.load(e, ttl, h, r, negotiated)
		if failed != nil { // 非 200 响应原样返回，不缓存
			for k, v := range failed.header {
				w.Header()[k] = v
			}
			w.WriteHeader(failed.code)
			w.Write(failed.buf.Bytes())
			return
		}
		if compressed {
			w.Header().Set("Content-Encoding", "gzip")
		}
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Cache-Control", "no-store")
		w.Write(body)
	}
}

// load 返回条目的缓存内容，过期时调用处理器重新计算（同一个键只有一个请求在计算，其余等待）。
// 用 defer 释放条目锁：处理器 panic 时 net/http 只结束该请求，锁若不释放，之后这个键的请求会全部永久挂起。
func (rc *respCache) load(e *cacheEntry, ttl time.Duration, h http.HandlerFunc, r *http.Request, negotiated bool) (body []byte, ctype string, compressed bool, failed *captureWriter) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !time.Now().After(e.expires) {
		rc.hits.Add(1)
		return rc.representation(e, negotiated)
	}
	rc.miss.Add(1)
	cw := &captureWriter{header: http.Header{}, code: http.StatusOK}
	h(cw, r)
	if cw.code != http.StatusOK || cw.header.Get("Set-Cookie") != "" || cw.header.Get("Content-Encoding") != "" {
		return nil, "", false, cw
	}
	e.gzipBody = nil
	body, ctype = cw.buf.Bytes(), cw.header.Get("Content-Type")
	if len(body) > rc.maxEntry { // 太大的响应不缓存：直接返回，下一次重新计算
		e.body, e.expires = nil, time.Time{}
		e.exp.Store(0)
		rc.account(e, 0)
		return body, ctype, false, nil
	}
	e.body, e.ctype, e.expires = body, ctype, time.Now().Add(ttl)
	e.exp.Store(e.expires.UnixNano())
	rc.account(e, int64(len(body)))
	return rc.representation(e, negotiated)
}

// Called under e.mu. Compression runs at most once per cacheable generation.
func (rc *respCache) representation(e *cacheEntry, negotiated bool) ([]byte, string, bool, *captureWriter) {
	if !negotiated || len(e.body) < 1024 {
		return e.body, e.ctype, false, nil
	}
	if e.gzipBody == nil {
		var buf bytes.Buffer
		gz := gzPool.Get().(*gzip.Writer)
		gz.Reset(&buf)
		_, err := gz.Write(e.body)
		closeErr := gz.Close()
		gz.Reset(io.Discard)
		gzPool.Put(gz)
		if err != nil || closeErr != nil {
			return e.body, e.ctype, false, nil
		}
		size := int64(len(e.body) + buf.Len())
		if size > int64(rc.maxEntry) || size > rc.maxBytes {
			return buf.Bytes(), e.ctype, true, nil
		}
		e.gzipBody = buf.Bytes()
		rc.account(e, size)
	}
	return e.gzipBody, e.ctype, true, nil
}

// size 返回缓存的响应体总字节数（监控指标用）。
func (rc *respCache) size() int64 {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.bytes
}

// clear 清空响应缓存（事件处置、疑似成功核查等写操作后调用，保证大屏立即反映最新计数）。
func (rc *respCache) clear() {
	if rc == nil {
		return
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rc.order.Init()
	rc.items = map[string]*list.Element{}
	rc.bytes = 0
}

// ---------------- gzip 压缩 ----------------

var gzPool = sync.Pool{New: func() any {
	w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
	return w
}}

type gzipWriter struct {
	http.ResponseWriter
	gz          *gzip.Writer
	wroteHeader bool
	compress    bool // 304/204 等无响应体的状态不压缩
}

func (g *gzipWriter) WriteHeader(code int) {
	if !g.wroteHeader {
		g.wroteHeader = true
		// 已经压缩好的响应（静态文件的预压缩结果）原样输出
		g.compress = code >= 200 && code != http.StatusNoContent && code != http.StatusNotModified && g.Header().Get("Content-Encoding") == ""
		if g.compress {
			g.gz = gzPool.Get().(*gzip.Writer)
			g.gz.Reset(g.ResponseWriter)
			g.Header().Del("Content-Length")
			g.Header().Set("Content-Encoding", "gzip")
		}
	}
	g.ResponseWriter.WriteHeader(code)
}

// Unwrap 返回底层的 ResponseWriter，供 http.ResponseController 调整连接期限、刷新缓冲。
func (g *gzipWriter) Unwrap() http.ResponseWriter { return g.ResponseWriter }

func (g *gzipWriter) Write(b []byte) (int, error) {
	if !g.wroteHeader {
		g.WriteHeader(http.StatusOK)
	}
	if !g.compress {
		return g.ResponseWriter.Write(b)
	}
	return g.gz.Write(b)
}

// gzipHandler 压缩 JSON 与静态资源（ECharts、地图数据压缩后约为原来的 1/3~1/5），SSE 与分段请求除外。
func gzipHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/stream" {
			w.Header().Add("Vary", "Accept-Encoding") // 无论是否压缩都声明，避免共享缓存把未压缩版本发给所有客户端
		}
		if !allowsGzip(r.Header.Get("Accept-Encoding")) || r.Header.Get("Range") != "" ||
			r.URL.Path == "/api/stream" || r.Method == http.MethodHead {
			next.ServeHTTP(w, r)
			return
		}
		gw := &gzipWriter{ResponseWriter: w}
		defer func() {
			if gw.gz != nil {
				gw.gz.Close()
				gw.gz.Reset(io.Discard)
				gzPool.Put(gw.gz)
			}
		}()
		next.ServeHTTP(gw, r)
	})
}

func allowsGzip(header string) bool {
	for part := range strings.SplitSeq(header, ",") {
		enc, options, has := strings.Cut(part, ";")
		if !strings.EqualFold(strings.TrimSpace(enc), "gzip") {
			continue
		}
		if !has {
			return true
		}
		name, value, ok := strings.Cut(options, "=")
		q, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		return ok && strings.EqualFold(strings.TrimSpace(name), "q") && err == nil && q > 0 && q <= 1
	}
	return false
}
