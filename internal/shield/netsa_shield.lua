-- netsa shield：在 OpenResty / nginx（需要 lua-nginx-module）中执行 netsa 下发的封禁名单与虚拟补丁。
-- 由 netsa guard 自动生成与更新（-backend shield），请勿手工修改。
--
-- nginx.conf 的 http 段：
--   lua_package_path "/etc/nginx/netsa/?.lua;;";
--   init_worker_by_lua_block { require("netsa_shield").init("/etc/nginx/netsa/netsa-shield.json") }
--   access_by_lua_block { require("netsa_shield").access() }
--
-- 设计：
--   * 名单与规则从 JSON 文件读取，每 5 秒检查一次是否有新版本，不需要重载 nginx；
--   * 任何内部错误都放行（fail-open），并记录到错误日志：防护组件不能让业务停摆；
--   * observe 模式只在错误日志中记录命中（netsa-shield observe ...），block 模式返回 403；
--   * 匹配前把 URI 解码两次并转为小写，与 netsa 的检测口径一致（编码绕过的大部分写法也能识别）。

local _M = { _VERSION = "1.0" }

local cjson = require "cjson.safe"
local ngx_re_find = ngx.re.find
local str_lower = string.lower

local conf_path
local state = { version = "", ips = {}, regex = {}, exact = {}, wild = {}, rules = 0 }
local last_check = 0

local function load()
    local f, err = io.open(conf_path, "rb")
    if not f then
        return nil, "cannot open " .. tostring(conf_path) .. ": " .. tostring(err)
    end
    local data = f:read("*a")
    f:close()
    local c = cjson.decode(data)
    if type(c) ~= "table" then
        return nil, "invalid json"
    end
    if c.version == state.version then
        return true
    end
    local s = { version = c.version or "", ips = {}, regex = {}, exact = {}, wild = {}, rules = 0, mode = c.mode or "observe" }
    for _, ip in ipairs(c.ips or {}) do
        s.ips[ip] = true
    end
    local bad = 0
    for _, r in ipairs(c.rules or {}) do
        if r.mode ~= "off" then
            if r.kind == "regex" and r.pattern then
                -- 预编译检查：PCRE 不接受的规则跳过，不影响其他规则
                local _, _, e = ngx_re_find("", r.pattern, "jo")
                if e then
                    bad = bad + 1
                    ngx.log(ngx.WARN, "netsa-shield skip rule ", r.id, ": ", e)
                else
                    local methods
                    if r.methods and #r.methods > 0 then
                        methods = {}
                        for _, m in ipairs(r.methods) do methods[m] = true end
                    end
                    s.regex[#s.regex + 1] = { id = r.id, mode = r.mode, target = r.target or "uri", pattern = r.pattern, methods = methods }
                    s.rules = s.rules + 1
                end
            elseif r.kind == "path" then
                local item = { id = r.id, mode = r.mode, query = r.query }
                if r.path_re and r.path_re ~= "" then
                    item.re = r.path_re
                    s.wild[#s.wild + 1] = item
                else
                    local list = s.exact[r.path] or {}
                    list[#list + 1] = item
                    s.exact[r.path] = list
                end
                s.rules = s.rules + 1
            end
        end
    end
    state = s
    ngx.log(ngx.NOTICE, "netsa-shield loaded version ", s.version, ": ", s.rules, " rules, ", #(c.ips or {}), " ips", bad > 0 and (", skipped " .. bad) or "")
    return true
end

local function maybe_reload()
    local now = ngx.now()
    if now - last_check < 5 then
        return
    end
    last_check = now
    local ok, err = load()
    if not ok then
        ngx.log(ngx.ERR, "netsa-shield load failed (keeping version ", state.version, "): ", err)
    end
end

function _M.init(path)
    conf_path = path
    local ok, err = pcall(load)
    if not ok then
        ngx.log(ngx.ERR, "netsa-shield init failed: ", err)
    end
end

-- 归一化：解码两次、剔除空字节、转小写；路径另外统一反斜杠、合并重复 /、去掉每段 ;参数 并解析 ./ 与 ../（防虚拟补丁路径绕过）
local function norm(s)
    if not s or s == "" then return "" end
    s = ngx.unescape_uri(ngx.unescape_uri(s))
    if s:find("\0", 1, true) then
        s = s:gsub("%z", "")
    end
    return str_lower(s)
end

local function norm_path(p)
    p = norm(p)
    if p:find("\\", 1, true) then
        p = p:gsub("\\", "/")
    end
    p = ngx.re.gsub(p, "/+", "/", "jo") or p
    if p:find(";", 1, true) then
        p = ngx.re.gsub(p, ";[^/]*", "", "jo") or p
    end
    if p:find("/.", 1, true) then
        local segs = {}
        for seg in p:gmatch("[^/]+") do
            if seg == ".." then
                if #segs > 0 then segs[#segs] = nil end
            elseif seg ~= "." then
                segs[#segs + 1] = seg
            end
        end
        p = "/" .. table.concat(segs, "/")
    end
    if #p > 1 and p:sub(-1) == "/" then
        p = p:sub(1, -2)
    end
    return p
end

local function query_ok(need, args)
    if not need then return true end
    for _, q in ipairs(need) do
        local name, value = q:match("^([^=]+)=(.*)$")
        if not name then name = q end
        local v = args[name]
        if v == nil then return false end
        if value then
            if type(v) == "table" then v = v[1] end
            if type(v) ~= "string" or str_lower(v) ~= str_lower(value) then return false end
        end
    end
    return true
end

-- decide 返回 动作（block / observe）、规则编号；不命中时返回 nil
local function decide()
    maybe_reload()
    local ip = ngx.var.remote_addr
    if ip and state.ips[ip] then
        return "block", "blocklist"
    end
    local raw = ngx.var.request_uri or ""
    local qpos = raw:find("?", 1, true)
    local path = norm_path(qpos and raw:sub(1, qpos - 1) or raw)
    local uri = norm(raw)
    local method = ngx.req.get_method()

    local list = state.exact[path]
    local args
    if list or #state.wild > 0 then
        args = ngx.req.get_uri_args(100)
    end
    if list then
        for _, r in ipairs(list) do
            if query_ok(r.query, args) then return r.mode, r.id end
        end
    end
    for _, r in ipairs(state.wild) do
        if ngx_re_find(path, r.re, "jo") and query_ok(r.query, args) then
            return r.mode, r.id
        end
    end

    local ua, ref
    for _, r in ipairs(state.regex) do
        if not r.methods or r.methods[method] then
            local subject
            if r.target == "path" then
                subject = path
            elseif r.target == "ua" then
                ua = ua or norm(ngx.var.http_user_agent)
                subject = ua
            elseif r.target == "referer" then
                ref = ref or norm(ngx.var.http_referer)
                subject = ref
            elseif r.target == "any" then
                ua = ua or norm(ngx.var.http_user_agent)
                ref = ref or norm(ngx.var.http_referer)
                subject = uri .. "\n" .. ua .. "\n" .. ref
            else
                subject = uri
            end
            if ngx_re_find(subject, r.pattern, "jo") then
                return r.mode, r.id
            end
        end
    end
    return nil
end

function _M.access()
    if not conf_path then return end
    local ok, action, rule = pcall(decide)
    if not ok then
        ngx.log(ngx.ERR, "netsa-shield error (request allowed): ", action)
        return
    end
    if not action then return end
    if action == "block" then
        ngx.log(ngx.WARN, "netsa-shield block rule=", rule, " client=", ngx.var.remote_addr, " request=", ngx.var.request_method, " ", ngx.var.request_uri)
        return ngx.exit(403)
    end
    ngx.log(ngx.WARN, "netsa-shield observe rule=", rule, " client=", ngx.var.remote_addr, " request=", ngx.var.request_method, " ", ngx.var.request_uri)
end

-- 供测试使用
_M._decide = decide
function _M._state() return state end

return _M
