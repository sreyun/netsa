#!/bin/sh
# netsa shield 在真实 OpenResty 中的集成测试：加载 Lua 模块与导出的虚拟补丁，发请求核对拦截与放行，
# 再改写名单确认 5 秒内热更新生效。用法：scripts/ci/shield-test.sh <netsa 程序>
set -eu
NETSA=${1:?用法: shield-test.sh <netsa 程序>}
T=$(mktemp -d)
mkdir -p "$T/shield" "$T/logs"
chmod 755 "$T" "$T/shield"   # OpenResty 的工作进程以 nobody 运行：目录必须对它可读（mktemp 建的目录是 700）
PORT=18187

echo '== 导出虚拟补丁（默认拦截）'
"$NETSA" guard -export-shield "$T/shield" -shield-mode block

cat > "$T/nginx.conf" <<EOF
worker_processes 2;
error_log $T/logs/error.log notice;
pid $T/nginx.pid;
events { worker_connections 64; }
http {
    access_log off;
    lua_package_path "$T/shield/?.lua;;";
    init_worker_by_lua_block { require("netsa_shield").init("$T/shield/netsa-shield.json") }
    server {
        listen 127.0.0.1:$PORT;
        location / {
            # 不能用 return：它在 rewrite 阶段就返回，请求到不了 access 阶段（与 proxy_pass 的真实部署不同）
            access_by_lua_block { require("netsa_shield").access() }
            content_by_lua_block { ngx.say("ok") }
        }
    }
}
EOF
openresty -p "$T" -c "$T/nginx.conf" -t
openresty -p "$T" -c "$T/nginx.conf"
trap 'openresty -p "$T" -c "$T/nginx.conf" -s stop 2>/dev/null || true' EXIT
sleep 1

fail=0
check() { # 期望状态码 说明 curl 参数...
    want=$1; what=$2; shift 2
    got=$(curl -s -o /dev/null -w '%{http_code}' --path-as-is "$@")
    if [ "$got" = "$want" ]; then echo "  ✓ $what → $got"; else echo "  ✗ $what → $got（期望 $want）"; fail=1; fi
}
B="http://127.0.0.1:$PORT"
echo '== 正常请求放行'
check 200 '首页' "$B/"
check 200 '带查询参数' "$B/search?q=hello+world&page=2"
check 200 '静态文件' "$B/static/app.js"
check 200 '普通 POST' -X POST -d 'name=alice' "$B/api/login"
echo '== 攻击请求拦截'
check 403 'UNION 注入' "$B/item?id=1%20union%20select%201,2,3"
check 403 '目录穿越' "$B/download?file=../../etc/passwd"
check 403 '命令注入' "$B/ping?host=127.0.0.1;cat%20/etc/passwd"
check 403 '二次编码的 UNION 注入' "$B/item?id=1%2520union%2520select%25201"
check 403 '已知漏洞接口（畅捷通 CRM 注入）' "$B/webservice/get_usedspace.php?site_id=1"
check 403 '已知漏洞接口加 ;参数绕过' "$B/webservice/get_usedspace.php;.js?site_id=1"
check 403 '已知漏洞接口加路径穿越归一化绕过' "$B/static/../webservice/get_usedspace.php?site_id=1"
check 403 '已知漏洞接口加反斜杠与空字节绕过' "$B/webservice%5cget_usedspace.php%2500?site_id=1"
check 200 '漏洞接口缺少必需参数不命中' "$B/webservice/get_usedspace.php"

echo '== 规则编译'
skipped=$(grep -c 'netsa-shield skip rule' "$T/logs/error.log" || true)
loaded=$(grep -m1 'netsa-shield loaded' "$T/logs/error.log" || true)
echo "  $loaded"
echo "  PCRE 不接受而跳过的规则：$skipped 条"
grep 'netsa-shield skip rule' "$T/logs/error.log" | head -5 || true
[ "$skipped" -le 3 ] || { echo '  ✗ 跳过的规则过多'; fail=1; }

echo '== 名单热更新（改写配置，5 秒内生效，不重载 nginx）'
"$NETSA" guard -export-shield "$T/shield" -shield-mode observe -shield-ips 127.0.0.1
sleep 6
check 403 '名单中的地址被拒绝' "$B/"
echo '== 观察模式只记录不拦截'
"$NETSA" guard -export-shield "$T/shield" -shield-mode observe
sleep 6
check 200 '观察模式下的 UNION 注入放行' "$B/item?id=1%20union%20select%201,2,3"
grep -q 'netsa-shield observe rule=sqli-union' "$T/logs/error.log" && echo '  ✓ 错误日志记录了观察命中' || { echo '  ✗ 没有记录观察命中'; fail=1; }

if grep -q 'netsa-shield error' "$T/logs/error.log"; then
    echo '  ✗ 模块出现内部错误：'; grep 'netsa-shield error' "$T/logs/error.log" | head -5; fail=1
fi
[ $fail -eq 0 ] && echo '✓ netsa shield 集成测试通过' || { echo '== 错误日志（最后 30 行）'; tail -30 "$T/logs/error.log"; exit 1; }
