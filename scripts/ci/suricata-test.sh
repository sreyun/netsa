#!/bin/sh
# 用真实的 Suricata 校验 netsa 生成的规则：全部规则都能加载（语法、关键字、PCRE 都正确）。
# 用法：scripts/ci/suricata-test.sh <netsa 程序>
set -eu
NETSA=${1:?用法: suricata-test.sh <netsa 程序>}
T=$(mktemp -d)
"$NETSA" guard -export-suricata "$T/netsa.rules" -shield-mode block -shield-ips 203.0.113.9,2001:db8::9
total=$(grep -vc '^#' "$T/netsa.rules" || true)
echo "生成规则 $total 条"
suricata -V
set +e
suricata -T -c /etc/suricata/suricata.yaml -S "$T/netsa.rules" -l "$T" -v > "$T/out.log" 2>&1
rc=$?
set -e
grep -iE 'rules successfully loaded|rules failed|error' "$T/out.log" | head -20
failed=$(grep -oE '[0-9]+ rules failed' "$T/out.log" | grep -oE '^[0-9]+' | tail -1)
loaded=$(grep -oE '[0-9]+ rules successfully loaded' "$T/out.log" | grep -oE '^[0-9]+' | tail -1)
echo "Suricata 加载成功 ${loaded:-?} 条，失败 ${failed:-?} 条（退出码 $rc）"
if [ "${failed:-1}" != "0" ] || [ $rc -ne 0 ]; then
    echo '✗ 有规则无法加载，相关错误：'
    grep -iE 'error|failed' "$T/out.log" | head -30
    exit 1
fi
echo '✓ Suricata 规则全部加载成功'
