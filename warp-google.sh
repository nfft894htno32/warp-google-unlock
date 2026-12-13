#!/bin/bash
# =========================================================
# VPS 全自动系统级 WARP 动态分流解锁脚本 (安全加固双栈版)
#
# 核心特性:
# 1. 安全合规：Dnsmasq 严格绑定回环监听，禁止公网开放递归 DNS；
#    私钥与 API 凭证强制 0600 权限隔离；不破坏系统原生包文件。
# 2. 完整双栈：修复 MTU=1280 符合 RFC 8200，补齐 IPv6 TCPMSS 与 QUIC 拦截；
#    在缺少 ip6table_nat 的内核上自动拦截目标 IPv6 回落 IPv4，零原生泄漏。
# 3. 隔离防环：采用独立策略路由表 51888 与 WireGuard FwMark 51889，
#    不冲突既有 wg0 隧道，彻底消除 Cloudflare Anycast 网段路由环路。
# 4. 代理兼容：基于 xt_owner 安全透明接管本机直连 53 端口 DNS 请求，
#    支持 --mode full|google|lite 三档分流，并提供 --export-proxy 原生出站配置导出。
# 5. 原子换新与自愈守护：注册新凭证成功并激活后再注销旧设备；
#    内置 warp-watchdog.timer 定时巡检与 flock 并发锁，防火墙重载或节点抖动自动自愈。
# =========================================================

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
NC='\033[0m'

# 独立策略路由表与防火墙标记（避开 WireGuard 默认 51820）
WARP_IFACE="warp0"
WARP_MARK="51888"
WARP_TABLE="51888"
WARP_WG_MARK="51889"
WARP_MANGLE_CHAIN="WARP_UNLOCK"
WARP_DNS_CHAIN="WARP_DNS_OUT"

STATE_DIR="/etc/warp-unlock"
STATE_FILE="${STATE_DIR}/state"
RESOLV_BAK="/etc/resolv.conf.warp.bak"
RESOLV_SYMLINK_FILE="${STATE_DIR}/resolv.symlink"
DNSMASQ_CONF_BAK="${STATE_DIR}/dnsmasq.conf.bak"

# 默认分流模式: full (谷歌+YouTube+AI) | google (仅谷歌全家桶+YouTube+Google AI) | lite (谷歌+AI，不含YouTube)
UNLOCK_MODE="full"

# 候选优质 WARP Endpoint 列表
WARP_ENDPOINTS=(
    "162.159.192.1:2408"
    "162.159.192.1:500"
    "162.159.193.10:2408"
    "162.159.193.10:500"
    "188.114.96.1:2408"
    "188.114.97.1:2408"
)

require_root() {
    if [[ $EUID -ne 0 ]]; then
        echo -e "${RED}[错误] 请使用 root 权限运行此脚本！${NC}"
        exit 1
    fi
}

# ---------------------------------------------------------
# 通用工具：提取默认路由网卡 (兼容以太网 / OpenVZ venet0 / PPPoE)
# ---------------------------------------------------------
detect_default_ifaces() {
    DEFAULT_IFACE=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
    DEFAULT_IFACE6=$(ip -6 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')

    DEFAULT_IFACE_ARG=""
    if [ -n "$DEFAULT_IFACE" ] && ip -4 addr show dev "$DEFAULT_IFACE" 2>/dev/null | grep -q "inet "; then
        DEFAULT_IFACE_ARG="--interface $DEFAULT_IFACE"
    fi

    DEFAULT_IFACE6_ARG=""
    if [ -n "$DEFAULT_IFACE6" ] && ip -6 addr show dev "$DEFAULT_IFACE6" scope global 2>/dev/null | grep -q "inet6 "; then
        DEFAULT_IFACE6_ARG="--interface $DEFAULT_IFACE6"
    fi
}

# ---------------------------------------------------------
# 状态持久化辅助函数
# ---------------------------------------------------------
save_state_file() {
    mkdir -p "$STATE_DIR"
    chmod 700 "$STATE_DIR"
    (
        umask 077
        cat > "$STATE_FILE" << EOF
UNLOCK_MODE=${UNLOCK_MODE}
RESOLVED_WAS_ACTIVE=${RESOLVED_WAS_ACTIVE:-0}
RESOLVED_WAS_ENABLED=${RESOLVED_WAS_ENABLED:-0}
DNSMASQ_WAS_INSTALLED=${DNSMASQ_WAS_INSTALLED:-0}
DNSMASQ_WAS_ACTIVE=${DNSMASQ_WAS_ACTIVE:-0}
DNSMASQ_CONF_MODIFIED=${DNSMASQ_CONF_MODIFIED:-0}
EOF
    )
}

load_state_file() {
    if [ -f "$STATE_FILE" ]; then
        local val
        val=$(awk -F= '/^UNLOCK_MODE=/{print $2}' "$STATE_FILE" 2>/dev/null)
        [ -n "$val" ] && UNLOCK_MODE="$val"
        RESOLVED_WAS_ACTIVE=$(awk -F= '/^RESOLVED_WAS_ACTIVE=/{print $2}' "$STATE_FILE" 2>/dev/null)
        RESOLVED_WAS_ENABLED=$(awk -F= '/^RESOLVED_WAS_ENABLED=/{print $2}' "$STATE_FILE" 2>/dev/null)
        DNSMASQ_WAS_INSTALLED=$(awk -F= '/^DNSMASQ_WAS_INSTALLED=/{print $2}' "$STATE_FILE" 2>/dev/null)
        DNSMASQ_WAS_ACTIVE=$(awk -F= '/^DNSMASQ_WAS_ACTIVE=/{print $2}' "$STATE_FILE" 2>/dev/null)
        DNSMASQ_CONF_MODIFIED=$(awk -F= '/^DNSMASQ_CONF_MODIFIED=/{print $2}' "$STATE_FILE" 2>/dev/null)
    fi
}

# 首次安装前完整快照系统 DNS 与服务状态（绝不覆写已有的原始快照）
backup_system_state() {
    mkdir -p "$STATE_DIR"
    chmod 700 "$STATE_DIR"

    local req_mode="$UNLOCK_MODE"
    if [ ! -f "$STATE_FILE" ]; then
        RESOLVED_WAS_ACTIVE=0
        RESOLVED_WAS_ENABLED=0
        systemctl is-active --quiet systemd-resolved 2>/dev/null && RESOLVED_WAS_ACTIVE=1
        systemctl is-enabled --quiet systemd-resolved 2>/dev/null && RESOLVED_WAS_ENABLED=1

        DNSMASQ_WAS_INSTALLED=0
        DNSMASQ_WAS_ACTIVE=0
        command -v dnsmasq &>/dev/null && DNSMASQ_WAS_INSTALLED=1
        systemctl is-active --quiet dnsmasq 2>/dev/null && DNSMASQ_WAS_ACTIVE=1
        DNSMASQ_CONF_MODIFIED=0
        save_state_file
    else
        load_state_file
        UNLOCK_MODE="$req_mode"
        save_state_file
    fi

    # 记录原生 /etc/resolv.conf（区分软链接与普通文件）
    if [ ! -f "$RESOLV_BAK" ] && [ ! -f "$RESOLV_SYMLINK_FILE" ]; then
        if [ -L /etc/resolv.conf ]; then
            local link_target
            link_target=$(readlink /etc/resolv.conf 2>/dev/null)
            if [ -n "$link_target" ]; then
                (umask 077 && echo "$link_target" > "$RESOLV_SYMLINK_FILE")
            fi
        fi
        if [ -s /etc/resolv.conf ]; then
            cp -L -f /etc/resolv.conf "$RESOLV_BAK" 2>/dev/null || true
        fi
    fi
}

restore_dns_and_services() {
    local FULL_UNINSTALL="${1:-0}"
    load_state_file

    # 1. 解除 /etc/resolv.conf 写保护并安全恢复
    chattr -i /etc/resolv.conf 2>/dev/null || true
    if [ -s "$RESOLV_SYMLINK_FILE" ]; then
        local orig_target
        orig_target=$(cat "$RESOLV_SYMLINK_FILE" 2>/dev/null)
        if [ -n "$orig_target" ]; then
            rm -f /etc/resolv.conf
            ln -sf "$orig_target" /etc/resolv.conf
        fi
    elif [ -s "$RESOLV_BAK" ]; then
        rm -f /etc/resolv.conf
        cp -f "$RESOLV_BAK" /etc/resolv.conf
    elif grep -qx 'nameserver 127.0.0.1' /etc/resolv.conf 2>/dev/null && [ "$(grep -c '^nameserver ' /etc/resolv.conf 2>/dev/null)" -le 1 ]; then
        rm -f /etc/resolv.conf
        cat > /etc/resolv.conf << 'EOF'
nameserver 8.8.8.8
nameserver 1.1.1.1
EOF
    fi

    if [ "$FULL_UNINSTALL" -eq 1 ]; then
        # 2. 恢复 /etc/dnsmasq.conf（若脚本曾修改）
        if [ "${DNSMASQ_CONF_MODIFIED:-0}" -eq 1 ] && [ -f "$DNSMASQ_CONF_BAK" ]; then
            cp -f "$DNSMASQ_CONF_BAK" /etc/dnsmasq.conf
        fi

        # 3. 恢复 dnsmasq 原生启停状态
        if [ "${DNSMASQ_WAS_ACTIVE:-0}" -eq 1 ]; then
            systemctl restart dnsmasq 2>/dev/null || true
        else
            systemctl stop dnsmasq 2>/dev/null || true
            [ "${DNSMASQ_WAS_INSTALLED:-0}" -eq 0 ] && systemctl disable dnsmasq 2>/dev/null || true
        fi

        # 4. 恢复 systemd-resolved（若原系统启用）
        if [ "${RESOLVED_WAS_ENABLED:-0}" -eq 1 ]; then
            systemctl enable systemd-resolved 2>/dev/null || true
        fi
        if [ "${RESOLVED_WAS_ACTIVE:-0}" -eq 1 ]; then
            systemctl start systemd-resolved 2>/dev/null || true
        fi

        # 5. 清理持久化 sysctl 配置
        if [ -f /etc/sysctl.d/99-warp-unlock.conf ]; then
            rm -f /etc/sysctl.d/99-warp-unlock.conf
            sysctl --system >/dev/null 2>&1 || true
        fi

        rm -f "$RESOLV_BAK"
        rm -rf "$STATE_DIR"
    else
        # 临时清理/重装前确保本机 DNS 立即可用（防止恢复 127.0.0.53 后 systemd-resolved 未启动导致断网）
        if [ "${RESOLVED_WAS_ENABLED:-0}" -eq 1 ]; then
            systemctl enable systemd-resolved 2>/dev/null || true
        fi
        if [ "${RESOLVED_WAS_ACTIVE:-0}" -eq 1 ]; then
            systemctl start systemd-resolved 2>/dev/null || true
        fi
        if grep -qE 'nameserver[[:space:]]+127\.0\.0\.53' /etc/resolv.conf 2>/dev/null && ! systemctl is-active --quiet systemd-resolved 2>/dev/null; then
            rm -f /etc/resolv.conf
            if [ -s /run/systemd/resolve/resolv.conf ]; then
                cp -f /run/systemd/resolve/resolv.conf /etc/resolv.conf
            else
                printf "nameserver 8.8.8.8\nnameserver 1.1.1.1\n" > /etc/resolv.conf
            fi
        fi
    fi
}

# ---------------------------------------------------------
# 功能 1：安全清理 WARP 运行时规则与残留（不破坏其他 wg 隧道与系统文件）
# ---------------------------------------------------------
auto_clean_old_warp() {
    local FULL_UNINSTALL="${1:-1}"
    echo -e "${YELLOW}[深度清理] 正在清除 WARP 策略路由、防火墙规则及配置残留...${NC}"

    # 0. 向 Cloudflare 注销释放当前设备注册
    if [ -f /etc/wireguard/warp-account.conf ]; then
        local OLD_ID OLD_TOKEN OLD_API_VER
        OLD_ID=$(awk -F= '/^DEV_ID=/{print $2}' /etc/wireguard/warp-account.conf 2>/dev/null)
        OLD_TOKEN=$(awk -F= '/^TOKEN=/{print $2}' /etc/wireguard/warp-account.conf 2>/dev/null)
        OLD_API_VER=$(awk -F= '/^API_VER=/{print $2}' /etc/wireguard/warp-account.conf 2>/dev/null)
        OLD_API_VER="${OLD_API_VER:-v0a2158}"
        if [ -n "$OLD_ID" ] && [ -n "$OLD_TOKEN" ]; then
            curl -4 -s -m 3 -X DELETE -H "Authorization: Bearer $OLD_TOKEN" \
                "https://api.cloudflareclient.com/${OLD_API_VER}/reg/$OLD_ID" >/dev/null 2>&1 || true
        fi
    fi

    # 1. 停止并禁用 watchdog、warp-unlock 服务与 dnsmasq
    systemctl stop warp-watchdog.timer warp-watchdog.service warp-unlock.service 2>/dev/null || true
    systemctl disable warp-watchdog.timer warp-watchdog.service warp-unlock.service 2>/dev/null || true
    systemctl stop dnsmasq 2>/dev/null || true

    # 2. 停止 WireGuard warp0 接口
    command -v wg-quick &>/dev/null && wg-quick down "$WARP_IFACE" 2>/dev/null || true
    ip link set dev "$WARP_IFACE" down 2>/dev/null || true
    ip link del dev "$WARP_IFACE" 2>/dev/null || true

    # 3. 清理自定义 mangle / nat 链与本脚本规则
    for ipt in iptables ip6tables; do
        command -v "$ipt" &>/dev/null || continue

        while "$ipt" -t mangle -D OUTPUT -j "$WARP_MANGLE_CHAIN" 2>/dev/null; do :; done
        while "$ipt" -t mangle -D PREROUTING -j "$WARP_MANGLE_CHAIN" 2>/dev/null; do :; done
        "$ipt" -t mangle -F "$WARP_MANGLE_CHAIN" 2>/dev/null || true
        "$ipt" -t mangle -X "$WARP_MANGLE_CHAIN" 2>/dev/null || true

        while "$ipt" -t nat -D OUTPUT -j "$WARP_DNS_CHAIN" 2>/dev/null; do :; done
        "$ipt" -t nat -F "$WARP_DNS_CHAIN" 2>/dev/null || true
        "$ipt" -t nat -X "$WARP_DNS_CHAIN" 2>/dev/null || true

        while "$ipt" -t mangle -D POSTROUTING -p tcp --tcp-flags SYN,RST SYN -o "$WARP_IFACE" -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null; do :; done
        while "$ipt" -t nat -D POSTROUTING -o "$WARP_IFACE" -j MASQUERADE 2>/dev/null; do :; done
    done

    while iptables -t filter -D FORWARD -p udp --dport 443 -m set --match-set warp_unlock dst -j REJECT --reject-with icmp-port-unreachable 2>/dev/null; do :; done
    while iptables -t filter -D OUTPUT -p udp --dport 443 -m set --match-set warp_unlock dst -j REJECT --reject-with icmp-port-unreachable 2>/dev/null; do :; done
    while ip6tables -t filter -D FORWARD -p udp --dport 443 -m set --match-set warp_unlock6 dst -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null; do :; done
    while ip6tables -t filter -D OUTPUT -p udp --dport 443 -m set --match-set warp_unlock6 dst -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null; do :; done
    while ip6tables -t filter -D FORWARD -m set --match-set warp_unlock6 dst -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null; do :; done
    while ip6tables -t filter -D OUTPUT -m set --match-set warp_unlock6 dst -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null; do :; done

    # 兼容清理旧版 51820 残留（仅删 warp_unlock / warp0 相关规则，绝不误伤既有 wg0 隧道）
    while iptables -t mangle -D OUTPUT -m set --match-set warp_unlock dst -j MARK --set-mark 51820 2>/dev/null; do :; done
    while iptables -t mangle -D PREROUTING -m set --match-set warp_unlock dst -j MARK --set-mark 51820 2>/dev/null; do :; done
    while ip6tables -t mangle -D OUTPUT -m set --match-set warp_unlock6 dst -j MARK --set-mark 51820 2>/dev/null; do :; done
    while ip6tables -t mangle -D PREROUTING -m set --match-set warp_unlock6 dst -j MARK --set-mark 51820 2>/dev/null; do :; done
    while ip6tables -t filter -D FORWARD -p udp --dport 443 -m set --match-set warp_unlock6 dst -j REJECT --reject-with icmp-port-unreachable 2>/dev/null; do :; done
    while ip6tables -t filter -D OUTPUT -p udp --dport 443 -m set --match-set warp_unlock6 dst -j REJECT --reject-with icmp-port-unreachable 2>/dev/null; do :; done

    # 4. 清理策略路由表 51888（仅在 table 51820 属于 warp0 时清理旧版 51820）
    while ip rule del fwmark "$WARP_MARK" lookup "$WARP_TABLE" 2>/dev/null; do :; done
    while ip rule del oif "$WARP_IFACE" lookup "$WARP_TABLE" 2>/dev/null; do :; done
    while ip -6 rule del fwmark "$WARP_MARK" lookup "$WARP_TABLE" 2>/dev/null; do :; done
    while ip -6 rule del oif "$WARP_IFACE" lookup "$WARP_TABLE" 2>/dev/null; do :; done
    ip route flush table "$WARP_TABLE" 2>/dev/null || true
    ip -6 route flush table "$WARP_TABLE" 2>/dev/null || true

    if ip route show table 51820 2>/dev/null | grep -q "dev $WARP_IFACE"; then
        while ip rule del fwmark 51820 lookup 51820 2>/dev/null; do :; done
        ip route flush table 51820 2>/dev/null || true
    fi
    if ip -6 route show table 51820 2>/dev/null | grep -q "dev $WARP_IFACE"; then
        while ip -6 rule del fwmark 51820 lookup 51820 2>/dev/null; do :; done
        ip -6 route flush table 51820 2>/dev/null || true
    fi

    # 5. 销毁 ipset 集合
    ipset destroy warp_unlock 2>/dev/null || true
    ipset destroy warp_unlock6 2>/dev/null || true

    # 6. 清除本脚本写入的配置文件（不触碰 /usr/bin/wg-quick 或 /tmp 通配）
    rm -f /etc/dnsmasq.d/warp_unlock.conf \
          /etc/dnsmasq.d/warp-google.conf \
          /usr/local/bin/warp-route-apply.sh \
          /usr/local/bin/warp-watchdog.sh \
          /etc/systemd/system/warp-unlock.service \
          /etc/systemd/system/warp-watchdog.service \
          /etc/systemd/system/warp-watchdog.timer \
          /etc/wireguard/warp0.conf \
          /etc/wireguard/warp-account.conf 2>/dev/null || true

    systemctl daemon-reload 2>/dev/null || true

    # 7. 恢复原生 DNS 与系统服务
    restore_dns_and_services "$FULL_UNINSTALL"
    echo -e "${GREEN}✓ 清理完毕！${NC}\n"
}

# ---------------------------------------------------------
# 功能 2：精准探测原生 IP 是否送中或处于 AI 受限区 (双栈探测)
# 返回值：0 = 建议/需要安装 WARP；1 = 原生定位正常；2 = 网络探测异常
# ---------------------------------------------------------
parse_google_geo() {
    echo "$1" | grep -oE '\[1,null,null,[0-9]+,[0-9]+,"[A-Z]{3}"' | head -n 1 | awk -F'"' '{print $2}'
}

parse_google_geo_alt() {
    echo "$1" | grep -oE '2,1,200,"[A-Z]{3}"' | head -n 1 | awk -F'"' '{print $2}'
}

parse_yt_region() {
    echo "$1" | grep -oE '"contentRegion":"[^"]*"' | head -n 1 | awk -F'"' '{print $4}'
}

check_native_songzhong() {
    detect_default_ifaces
    echo -e "${CYAN}[检测] 正在深度探测当前 VPS 原生出口的 Google / YouTube / Gemini 归属...${NC}"

    local CURRENT_IP4 CURRENT_IP6
    CURRENT_IP4=$(curl -s -4 --max-time 5 $DEFAULT_IFACE_ARG https://api.ipify.org 2>/dev/null || \
                  curl -s -4 --max-time 5 $DEFAULT_IFACE_ARG https://ip.sb 2>/dev/null || \
                  curl -s -4 --max-time 5 $DEFAULT_IFACE_ARG https://ifconfig.me 2>/dev/null)
    echo -e "当前原生 IPv4: ${YELLOW}${CURRENT_IP4:-无/不可达}${NC}"

    if [ -n "$DEFAULT_IFACE6_ARG" ]; then
        CURRENT_IP6=$(curl -s -6 --max-time 5 $DEFAULT_IFACE6_ARG https://api64.ipify.org 2>/dev/null || \
                      curl -s -6 --max-time 5 $DEFAULT_IFACE6_ARG https://ip.sb 2>/dev/null)
        echo -e "当前原生 IPv6: ${YELLOW}${CURRENT_IP6:-无/不可达}${NC}"
    fi

    local IS_SONGZHONG=0
    local IS_AI_LIMITED=0
    local PROBE_OK=0
    local REASON=""
    local GOOGLE_GEO=""
    local GOOGLE_GEO6=""
    local YT_REGION=""
    local YT_REGION6=""

    # 探测 IPv4 Google
    local GOOGLE_PAGE GOOGLE_HEADER LOCATION
    GOOGLE_PAGE=$(curl -sL -4 --max-time 8 $DEFAULT_IFACE_ARG \
        -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36" \
        -H "Accept-Language: en-US,en" \
        "https://www.google.com" 2>/dev/null)
    if [ -n "$GOOGLE_PAGE" ]; then
        PROBE_OK=1
        GOOGLE_GEO=$(parse_google_geo "$GOOGLE_PAGE")
        [ -z "$GOOGLE_GEO" ] && GOOGLE_GEO=$(parse_google_geo_alt "$GOOGLE_PAGE")
    fi

    GOOGLE_HEADER=$(curl -sI -4 --max-time 6 $DEFAULT_IFACE_ARG "https://www.google.com" 2>/dev/null)
    LOCATION=$(echo "$GOOGLE_HEADER" | grep -i "^location:" | awk '{print $2}' | tr -d '\r')

    if [ "$GOOGLE_GEO" = "CHN" ]; then
        IS_SONGZHONG=1
        REASON="Google 搜索 IPv4 底层识别地区为中国 ($GOOGLE_GEO)"
    elif [ "$GOOGLE_GEO" = "HKG" ]; then
        IS_AI_LIMITED=1
        REASON="Google 搜索 IPv4 识别地区为香港 ($GOOGLE_GEO，AI 服务受限)"
    elif echo "$LOCATION" | grep -qiE "google\.cn"; then
        IS_SONGZHONG=1
        REASON="Google 搜索被重定向至 $LOCATION"
    elif echo "$LOCATION" | grep -qiE "google\.com\.hk"; then
        IS_AI_LIMITED=1
        REASON="Google 搜索被重定向至香港域名 ($LOCATION)"
    elif echo "$GOOGLE_PAGE" | grep -qiE '"gl":"cn"'; then
        IS_SONGZHONG=1
        REASON="Google 页面标注地区为中国 (gl: cn)"
    fi

    # 探测 IPv4 YouTube Premium
    local YT_RES
    YT_RES=$(curl -sSL -4 --max-time 8 $DEFAULT_IFACE_ARG \
        -H "Accept-Language: en" \
        -b "YSC=BiCUU3-5Gdk; CONSENT=YES+cb.20220301-11-p0.en+FX+700; GPS=1; VISITOR_INFO1_LIVE=4VwPMkB7W5A; PREF=tz=Asia.Shanghai" \
        "https://www.youtube.com/premium" 2>/dev/null)
    if [ -n "$YT_RES" ]; then
        PROBE_OK=1
        YT_REGION=$(parse_yt_region "$YT_RES")
        if echo "$YT_RES" | grep -q "www.google.cn" || echo "$YT_RES" | grep -qiE '"countryCode":"CN"|"contentRegion":"CN"'; then
            IS_SONGZHONG=1
            REASON="${REASON:+$REASON; }YouTube IPv4 返回送中标记 [CN]"
        elif is_restricted_country_code "$YT_REGION"; then
            IS_AI_LIMITED=1
            REASON="${REASON:+$REASON; }YouTube IPv4 地区为 [$YT_REGION] (受限区)"
        fi
    fi

    # 若存在全局 IPv6 出口，额外探测 IPv6 是否送中（双栈 VPS 高发漏判点）
    if [ -n "$DEFAULT_IFACE6_ARG" ]; then
        local GOOGLE_PAGE6 YT_RES6
        GOOGLE_PAGE6=$(curl -sL -6 --max-time 7 $DEFAULT_IFACE6_ARG \
            -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36" \
            -H "Accept-Language: en-US,en" \
            "https://www.google.com" 2>/dev/null)
        if [ -n "$GOOGLE_PAGE6" ]; then
            PROBE_OK=1
            GOOGLE_GEO6=$(parse_google_geo "$GOOGLE_PAGE6")
            [ -z "$GOOGLE_GEO6" ] && GOOGLE_GEO6=$(parse_google_geo_alt "$GOOGLE_PAGE6")
            if [ "$GOOGLE_GEO6" = "CHN" ]; then
                IS_SONGZHONG=1
                REASON="${REASON:+$REASON; }原生 IPv6 Google 定位为中国 ($GOOGLE_GEO6)"
            elif [ "$GOOGLE_GEO6" = "HKG" ]; then
                IS_AI_LIMITED=1
                REASON="${REASON:+$REASON; }原生 IPv6 Google 定位为香港 ($GOOGLE_GEO6)"
            fi
        fi

        YT_RES6=$(curl -sSL -6 --max-time 7 $DEFAULT_IFACE6_ARG \
            -H "Accept-Language: en" \
            -b "YSC=BiCUU3-5Gdk; CONSENT=YES+cb.20220301-11-p0.en+FX+700; GPS=1; VISITOR_INFO1_LIVE=4VwPMkB7W5A; PREF=tz=Asia.Shanghai" \
            "https://www.youtube.com/premium" 2>/dev/null)
        if [ -n "$YT_RES6" ]; then
            YT_REGION6=$(parse_yt_region "$YT_RES6")
            if echo "$YT_RES6" | grep -q "www.google.cn" || [ "$YT_REGION6" = "CN" ]; then
                IS_SONGZHONG=1
                REASON="${REASON:+$REASON; }原生 IPv6 YouTube 送中 [CN]"
            elif is_restricted_country_code "$YT_REGION6"; then
                IS_AI_LIMITED=1
                REASON="${REASON:+$REASON; }原生 IPv6 YouTube 地区为 [$YT_REGION6] (受限区)"
            fi
        fi
    fi

    # 探测原生 Gemini 可用性
    local GEMINI_NATIVE_BLOCKED=0
    local GEMINI_PROBE
    GEMINI_PROBE=$(curl -sL -4 --max-time 7 $DEFAULT_IFACE_ARG \
        -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36" \
        -H "Accept-Language: en-US,en" \
        "https://gemini.google.com" 2>/dev/null)
    if [ -n "$GEMINI_PROBE" ] && echo "$GEMINI_PROBE" | grep -qiE "not supported in your country|country_unavailable|not available in your region|isn't available"; then
        GEMINI_NATIVE_BLOCKED=1
        IS_AI_LIMITED=1
        REASON="${REASON:+$REASON; }原生 IP 无法访问 Gemini (地区受限)"
    fi

    echo "--------------------------------------------------------"
    echo -e "IPv4 Google 定位:   ${YELLOW}${GOOGLE_GEO:-未知}${NC} | YouTube 地区: ${YELLOW}[${YT_REGION:-未知}]${NC}"
    if [ -n "$DEFAULT_IFACE6_ARG" ]; then
        echo -e "IPv6 Google 定位:   ${YELLOW}${GOOGLE_GEO6:-未知}${NC} | YouTube 地区: ${YELLOW}[${YT_REGION6:-未知}]${NC}"
    fi
    if [ $PROBE_OK -eq 0 ]; then
        echo -e "综合归属判定:       ${YELLOW}⚠ 原生网络探测失败（未能连接 Google/YouTube，请检查出口网络或 DNS）${NC}"
        echo "--------------------------------------------------------"
        return 2
    elif [ $IS_SONGZHONG -eq 1 ]; then
        echo -e "异常特征详情:       ${RED}$REASON${NC}"
        echo -e "综合归属判定:       ${RED}🔴 已确认送中 (Google/YouTube 服务受限)${NC}"
        echo "--------------------------------------------------------"
        return 0
    elif [ $IS_AI_LIMITED -eq 1 ] || [ $GEMINI_NATIVE_BLOCKED -eq 1 ]; then
        echo -e "异常特征详情:       ${YELLOW}$REASON${NC}"
        echo -e "综合归属判定:       ${YELLOW}🟡 Google/YouTube 未送中，但 AI 或部分服务处于受限区${NC}"
        echo "--------------------------------------------------------"
        return 0
    else
        echo -e "综合归属判定:       ${GREEN}🟢 原生定位良好 (未送中)${NC}"
        echo "--------------------------------------------------------"
        return 1
    fi
}

# ---------------------------------------------------------
# 安装核心依赖并校验底层内核能力
# ---------------------------------------------------------
detect_dnsmasq_bind_line() {
    local bind_line="bind-interfaces"
    if grep -Eq '^[[:space:]]*bind-dynamic' /etc/dnsmasq.conf 2>/dev/null; then
        echo "# bind-dynamic detected in /etc/dnsmasq.conf"
        return 0
    fi
    for _cf in /etc/dnsmasq.d/*.conf; do
        [ -f "$_cf" ] || continue
        [ "$_cf" = "/etc/dnsmasq.d/warp_unlock.conf" ] && continue
        if grep -Eq '^[[:space:]]*bind-dynamic' "$_cf" 2>/dev/null; then
            echo "# bind-dynamic detected in ${_cf}"
            return 0
        fi
    done
    echo "$bind_line"
}

install_dependencies() {
    echo -e "\n${CYAN}[1/4] 正在检查并安装必要底层网络组件...${NC}"
    local PKG_LOG
    PKG_LOG=$(mktemp /tmp/warp-pkg.XXXXXX 2>/dev/null || echo "/tmp/warp-pkg.log")

    # 预先写入最小回环保护配置，防止刚装完 dnsmasq 时在 0.0.0.0:53 暴露或被 systemd-resolved 抢占报错
    if [ ! -f /etc/dnsmasq.d/warp_unlock.conf ]; then
        mkdir -p /etc/dnsmasq.d
        local PRE_BIND
        PRE_BIND=$(detect_dnsmasq_bind_line)
        cat > /etc/dnsmasq.d/warp_unlock.conf << EOF
listen-address=127.0.0.1
interface=lo
no-dhcp-interface=lo
${PRE_BIND}
EOF
    fi

    if command -v apt-get &>/dev/null; then
        export DEBIAN_FRONTEND=noninteractive
        if ! apt-get update -y >"$PKG_LOG" 2>&1; then
            echo -e "${YELLOW}[提示] apt-get update 首次尝试失败，等待锁释放后重试...${NC}"
            sleep 3
            if ! apt-get update -y >>"$PKG_LOG" 2>&1; then
                echo -e "${RED}[错误] apt-get update 失败！日志片段：${NC}"
                tail -n 15 "$PKG_LOG"
                rm -f "$PKG_LOG"
                return 1
            fi
        fi

        # 在 Debian/Ubuntu 安装阶段暂时阻止 postinst 自动拉起 dnsmasq（避免与 systemd-resolved 抢占 53 端口导致安装退出 100）
        local CREATED_POLICY_RC=0
        if [ ! -e /usr/sbin/policy-rc.d ]; then
            cat > /usr/sbin/policy-rc.d << 'EOF'
#!/bin/sh
exit 101
EOF
            chmod +x /usr/sbin/policy-rc.d
            CREATED_POLICY_RC=1
        fi

        local APT_RC=0
        apt-get install -y wireguard-tools ipset dnsmasq curl iptables iproute2 jq e2fsprogs ca-certificates procps util-linux >>"$PKG_LOG" 2>&1 || APT_RC=$?

        if [ "$CREATED_POLICY_RC" -eq 1 ]; then
            rm -f /usr/sbin/policy-rc.d
        fi

        if [ "$APT_RC" -ne 0 ]; then
            if command -v dnsmasq &>/dev/null; then
                systemctl stop dnsmasq 2>/dev/null || true
                dpkg --configure -a >>"$PKG_LOG" 2>&1 || true
            fi
            if ! dpkg -s wireguard-tools ipset dnsmasq curl iptables iproute2 jq >/dev/null 2>&1; then
                echo -e "${RED}[错误] apt-get install 安装核心依赖失败！日志片段：${NC}"
                tail -n 20 "$PKG_LOG"
                rm -f "$PKG_LOG"
                return 1
            fi
        fi
    elif command -v dnf &>/dev/null; then
        dnf install -y epel-release >>"$PKG_LOG" 2>&1 || true
        if ! dnf install -y wireguard-tools ipset dnsmasq curl iptables iproute jq e2fsprogs ca-certificates procps-ng util-linux >>"$PKG_LOG" 2>&1; then
            echo -e "${RED}[错误] dnf install 安装核心依赖失败！日志片段：${NC}"
            tail -n 20 "$PKG_LOG"
            rm -f "$PKG_LOG"
            return 1
        fi
    elif command -v yum &>/dev/null; then
        yum install -y epel-release >>"$PKG_LOG" 2>&1 || true
        if ! yum install -y wireguard-tools ipset dnsmasq curl iptables iproute jq e2fsprogs ca-certificates procps-ng util-linux >>"$PKG_LOG" 2>&1; then
            echo -e "${RED}[错误] yum install 安装核心依赖失败！日志片段：${NC}"
            tail -n 20 "$PKG_LOG"
            rm -f "$PKG_LOG"
            return 1
        fi
    else
        echo -e "${RED}[错误] 未检测到受支持的包管理器 (apt/dnf/yum)！${NC}"
        rm -f "$PKG_LOG"
        return 1
    fi
    rm -f "$PKG_LOG"

    # 校验关键二进制文件
    local missing=()
    for bin in wg wg-quick ipset dnsmasq iptables curl jq ip; do
        command -v "$bin" &>/dev/null || missing+=("$bin")
    done
    if [ ${#missing[@]} -gt 0 ]; then
        echo -e "${RED}[错误] 以下核心工具缺失，无法继续：${missing[*]}${NC}"
        return 1
    fi

    # 校验内核 WireGuard 或用户态 wireguard-go 能力
    modprobe wireguard 2>/dev/null || true
    if ip link add dev _wg_probe type wireguard 2>/dev/null; then
        ip link del dev _wg_probe 2>/dev/null || true
    elif command -v wireguard-go &>/dev/null || command -v boringtun &>/dev/null; then
        echo -e "${YELLOW}[提示] 内核无 WireGuard 模块，将使用用户态 WireGuard 实现。${NC}"
    else
        echo -e "${RED}[错误] 当前系统内核不支持 WireGuard，且未安装 wireguard-go/boringtun (OpenVZ/LXC 请先开启 TUN 并安装 wireguard-go)。${NC}"
        return 1
    fi

    echo -e "${GREEN}✓ 底层网络组件与内核能力检查通过${NC}"
    return 0
}

# ---------------------------------------------------------
# Cloudflare WARP API 注册与凭证严格校验 (供首次安装与原子换新共用)
# 参数: $1 = Endpoint
# 输出全局: REG_DEV_ID, REG_TOKEN, REG_PRIVKEY, REG_IPV4, REG_IPV6, REG_PEER_PUBKEY, REG_ENDPOINT, REG_API_VER, REG_CLIENT_ID
# 返回值: 0 成功; 1 失败; 2 HTTP 429 限流
# ---------------------------------------------------------
register_warp_device() {
    local TARGET_EP="${1:-${WARP_ENDPOINTS[0]}}"
    REG_ENDPOINT="$TARGET_EP"
    REG_API_VER=""
    REG_CLIENT_ID=""

    REG_PRIVKEY=$(wg genkey 2>/dev/null)
    local PUBKEY
    PUBKEY=$(echo "$REG_PRIVKEY" | wg pubkey 2>/dev/null)
    if [ -z "$REG_PRIVKEY" ] || [ -z "$PUBKEY" ]; then
        echo -e "${RED}[错误] 生成 WireGuard 密钥对失败！${NC}"
        return 1
    fi

    # 生成 22 位随机 INSTALL_ID 与 FCM_TOKEN
    local INSTALL_ID FCM_TOKEN
    INSTALL_ID=$(head -c 24 /dev/urandom | base32 2>/dev/null | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9' | head -c 22)
    [ ${#INSTALL_ID} -lt 22 ] && INSTALL_ID=$(tr -dc 'a-z0-9' </dev/urandom | head -c 22)
    FCM_TOKEN="${INSTALL_ID}:APA91b$(head -c 110 /dev/urandom | base32 2>/dev/null | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9' | head -c 134)"

    local RAW_RESP HTTP_CODE RESPONSE API_VER="v0a2158" CF_CLIENT_VER="a-6.3-2158"
    local TOS
    TOS=$(date -u +%Y-%m-%dT%H:%M:%S.000Z)

    RAW_RESP=$(curl -4 -s --max-time 10 -w "\n%{http_code}" -X POST \
        -H 'User-Agent: okhttp/3.12.1' \
        -H "CF-Client-Version: ${CF_CLIENT_VER}" \
        -H 'Content-Type: application/json' \
        -d "{\"key\":\"$PUBKEY\",\"install_id\":\"$INSTALL_ID\",\"fcm_token\":\"$FCM_TOKEN\",\"tos\":\"$TOS\",\"model\":\"PC\",\"serial_number\":\"$INSTALL_ID\",\"locale\":\"en_US\"}" \
        "https://api.cloudflareclient.com/${API_VER}/reg" 2>/dev/null)
    HTTP_CODE=$(echo "$RAW_RESP" | tail -n 1)
    RESPONSE=$(echo "$RAW_RESP" | sed '$d')

    if [ "$HTTP_CODE" = "429" ]; then
        echo -e "${YELLOW}[限流] Cloudflare WARP API 返回 HTTP 429，请稍后再试。${NC}"
        return 2
    fi

    # 非 429 异常时尝试备用 API 版本
    if [ "$HTTP_CODE" != "200" ] || [ -z "$RESPONSE" ] || ! echo "$RESPONSE" | jq -e '.id and .token' >/dev/null 2>&1; then
        API_VER="v0a2483"
        CF_CLIENT_VER="a-6.10-2483"
        RAW_RESP=$(curl -4 -s --max-time 10 -w "\n%{http_code}" -X POST \
            -H 'User-Agent: okhttp/3.12.1' \
            -H "CF-Client-Version: ${CF_CLIENT_VER}" \
            -H 'Content-Type: application/json' \
            -d "{\"key\":\"$PUBKEY\",\"install_id\":\"$INSTALL_ID\",\"fcm_token\":\"$FCM_TOKEN\",\"tos\":\"$TOS\",\"model\":\"PC\",\"serial_number\":\"$INSTALL_ID\",\"locale\":\"en_US\"}" \
            "https://api.cloudflareclient.com/${API_VER}/reg" 2>/dev/null)
        HTTP_CODE=$(echo "$RAW_RESP" | tail -n 1)
        RESPONSE=$(echo "$RAW_RESP" | sed '$d')
        [ "$HTTP_CODE" = "429" ] && { echo -e "${YELLOW}[限流] Cloudflare API 触发 429 限制。${NC}"; return 2; }
    fi

    if [ "$HTTP_CODE" != "200" ] || [ -z "$RESPONSE" ]; then
        echo -e "${RED}[错误] Cloudflare WARP 注册请求失败 (HTTP ${HTTP_CODE:-000})！${NC}"
        return 1
    fi

    # 严格使用 jq 校验字段完整性（绝不使用假默认值掩盖错误）
    REG_API_VER="$API_VER"
    REG_DEV_ID=$(jq -r '.id // empty' <<< "$RESPONSE" 2>/dev/null)
    REG_TOKEN=$(jq -r '.token // empty' <<< "$RESPONSE" 2>/dev/null)
    REG_IPV4=$(jq -r '.config.interface.addresses.v4 // empty' <<< "$RESPONSE" 2>/dev/null)
    REG_IPV6=$(jq -r '.config.interface.addresses.v6 // empty' <<< "$RESPONSE" 2>/dev/null)
    REG_PEER_PUBKEY=$(jq -r '.config.peers[0].public_key // empty' <<< "$RESPONSE" 2>/dev/null)
    REG_CLIENT_ID=$(jq -r '.config.client_id // empty' <<< "$RESPONSE" 2>/dev/null)

    [ -z "$REG_IPV4" ] && REG_IPV4="172.16.0.2"

    if [ -z "$REG_DEV_ID" ] || [ -z "$REG_TOKEN" ] || [ -z "$REG_IPV6" ] || [ -z "$REG_PEER_PUBKEY" ]; then
        echo -e "${RED}[错误] Cloudflare API 返回结构异常，缺少关键配置字段，已拒绝写入！${NC}"
        return 1
    fi

    # 激活 warp_enabled: true
    local PATCH_RAW PATCH_CODE PATCH_RES WARP_ACTIVE
    PATCH_RAW=$(curl -4 -s --max-time 10 -w "\n%{http_code}" -X PATCH \
        -H 'User-Agent: okhttp/3.12.1' \
        -H "CF-Client-Version: ${CF_CLIENT_VER}" \
        -H 'Content-Type: application/json' \
        -H "Authorization: Bearer $REG_TOKEN" \
        -d '{"warp_enabled":true}' \
        "https://api.cloudflareclient.com/${API_VER}/reg/$REG_DEV_ID" 2>/dev/null)
    PATCH_CODE=$(echo "$PATCH_RAW" | tail -n 1)
    PATCH_RES=$(echo "$PATCH_RAW" | sed '$d')
    WARP_ACTIVE=$(jq -r '.warp_enabled // empty' <<< "$PATCH_RES" 2>/dev/null)

    if [ "$PATCH_CODE" != "200" ] || [ "$WARP_ACTIVE" != "true" ]; then
        echo -e "${YELLOW}[警告] WARP 授权激活状态未明确返回 true (HTTP ${PATCH_CODE:-000})，请留意后续连通性验收。${NC}"
    fi

    return 0
}

write_warp_configs() {
    mkdir -p /etc/wireguard
    chmod 700 /etc/wireguard

    (
        umask 077
        cat > /etc/wireguard/warp-account.conf << EOF
DEV_ID=$REG_DEV_ID
TOKEN=$REG_TOKEN
API_VER=${REG_API_VER:-v0a2158}
CLIENT_ID=${REG_CLIENT_ID:-}
EOF

        # 关键修复:
        # 1. MTU=1280 满足 RFC 8200 IPv6 最小链路 MTU 要求，防止内核自动剥离 IPv6
        # 2. FwMark=51889 配合 mangle RETURN 彻底消除外层 UDP 路由环路
        # 3. 路由表使用独立 51888，不污染既有 51820 WireGuard 隧道
        cat > /etc/wireguard/warp0.conf << EOF
[Interface]
PrivateKey = $REG_PRIVKEY
Address = ${REG_IPV4}/32, ${REG_IPV6}/128
MTU = 1280
FwMark = ${WARP_WG_MARK}
Table = off
PostUp = ip route replace default dev ${WARP_IFACE} table ${WARP_TABLE}; ip -6 route replace default dev ${WARP_IFACE} table ${WARP_TABLE} 2>/dev/null || true
PostDown = ip route flush table ${WARP_TABLE} 2>/dev/null || true; ip -6 route flush table ${WARP_TABLE} 2>/dev/null || true

[Peer]
PublicKey = ${REG_PEER_PUBKEY}
Endpoint = ${REG_ENDPOINT}
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 10
EOF
    )
}

setup_warp_profile() {
    local TARGET_EP="${1:-${WARP_ENDPOINTS[0]}}"
    echo -e "\n${CYAN}[2/4] 正在通过 Cloudflare 原生 API 注册并校验 WARP 节点配置...${NC}"

    register_warp_device "$TARGET_EP"
    local rc=$?
    if [ $rc -ne 0 ]; then
        echo -e "${RED}[错误] WARP 节点注册失败，已中止配置写入以保护现有网络环境！${NC}"
        return $rc
    fi

    write_warp_configs
    echo -e "${GREEN}✓ Cloudflare WARP 节点配置已安全生成 (0600 权限, MTU=1280, Endpoint: $TARGET_EP)${NC}"
    return 0
}

# ---------------------------------------------------------
# 配置 Dnsmasq 安全回环嗅探（彻底修复公网开放 DNS 漏洞）
# ---------------------------------------------------------
setup_dnsmasq_rules() {
    echo -e "\n${CYAN}[3/4] 正在配置 Dnsmasq 安全回环动态域名嗅探...${NC}"
    mkdir -p /etc/dnsmasq.d

    # 确保 /etc/dnsmasq.conf 加载 /etc/dnsmasq.d
    if [ -f /etc/dnsmasq.conf ] && ! grep -Eq '^[[:space:]]*conf-dir=/etc/dnsmasq\.d' /etc/dnsmasq.conf; then
        [ ! -f "$DNSMASQ_CONF_BAK" ] && cp -f /etc/dnsmasq.conf "$DNSMASQ_CONF_BAK"
        echo "conf-dir=/etc/dnsmasq.d,*.conf" >> /etc/dnsmasq.conf
        DNSMASQ_CONF_MODIFIED=1
        save_state_file
    fi

    # 检查 dnsmasq 是否编译了 ipset 支持
    if dnsmasq -v 2>/dev/null | grep -qi "no-ipset"; then
        echo -e "${RED}[错误] 当前系统安装的 dnsmasq 编译时禁用了 ipset 支持 (no-ipset)，无法动态入库！${NC}"
        return 1
    fi

    # 检测回环地址 ::1 是否可用，避免在纯 IPv4 内核上 bind-interfaces 报错
    local LISTEN_ADDRS="127.0.0.1"
    if ip -6 addr show dev lo 2>/dev/null | grep -q "::1"; then
        LISTEN_ADDRS="127.0.0.1,::1"
    fi

    local DNSMASQ_USER_LINE=""
    if id -u dnsmasq &>/dev/null; then
        DNSMASQ_USER_LINE="user=dnsmasq"
    elif id -u nobody &>/dev/null; then
        DNSMASQ_USER_LINE="user=nobody"
    fi

    # 预先创建 ipset 集合，确保 dnsmasq 启动后立即可写入
    ipset create warp_unlock hash:net timeout 86400 -exist
    ipset create warp_unlock6 hash:net family inet6 timeout 86400 -exist

    local BIND_LINE
    BIND_LINE=$(detect_dnsmasq_bind_line)

    cat > /etc/dnsmasq.d/warp_unlock.conf << EOF
# 安全加固：仅监听本机回环地址，杜绝公网 Open DNS Resolver 放大攻击漏洞
listen-address=${LISTEN_ADDRS}
interface=lo
no-dhcp-interface=lo
${BIND_LINE}
${DNSMASQ_USER_LINE}
server=8.8.8.8
server=1.1.1.1
cache-size=2000
no-resolv
clear-on-reload

# ----------------- 1. Google 完整顶级域与全系列核心基础服务 -----------------
ipset=/google/warp_unlock,warp_unlock6
ipset=/google.com/warp_unlock,warp_unlock6
ipset=/google.co.jp/warp_unlock,warp_unlock6
ipset=/google.com.hk/warp_unlock,warp_unlock6
ipset=/google.com.tw/warp_unlock,warp_unlock6
ipset=/google.cn/warp_unlock,warp_unlock6
ipset=/google.com.sg/warp_unlock,warp_unlock6
ipset=/google.co.kr/warp_unlock,warp_unlock6
ipset=/google.co.uk/warp_unlock,warp_unlock6
ipset=/google.de/warp_unlock,warp_unlock6
ipset=/google.fr/warp_unlock,warp_unlock6
ipset=/google.ca/warp_unlock,warp_unlock6
ipset=/google.com.au/warp_unlock,warp_unlock6
ipset=/google.com.br/warp_unlock,warp_unlock6
ipset=/google.es/warp_unlock,warp_unlock6
ipset=/google.it/warp_unlock,warp_unlock6
ipset=/google.nl/warp_unlock,warp_unlock6
ipset=/google.pl/warp_unlock,warp_unlock6
ipset=/google.co.in/warp_unlock,warp_unlock6
ipset=/googleapis.com/warp_unlock,warp_unlock6
ipset=/googleapis.cn/warp_unlock,warp_unlock6
ipset=/googleusercontent.com/warp_unlock,warp_unlock6
ipset=/gstatic.com/warp_unlock,warp_unlock6
ipset=/gstatic.cn/warp_unlock,warp_unlock6
ipset=/1e100.net/warp_unlock,warp_unlock6
ipset=/google-analytics.com/warp_unlock,warp_unlock6
ipset=/googletagmanager.com/warp_unlock,warp_unlock6
ipset=/goo.gl/warp_unlock,warp_unlock6
ipset=/g.co/warp_unlock,warp_unlock6
ipset=/google.dev/warp_unlock,warp_unlock6
ipset=/web.dev/warp_unlock,warp_unlock6
ipset=/chrome.com/warp_unlock,warp_unlock6
ipset=/withgoogle.com/warp_unlock,warp_unlock6
ipset=/gmail.com/warp_unlock,warp_unlock6
ipset=/recaptcha.net/warp_unlock,warp_unlock6
ipset=/doubleclick.net/warp_unlock,warp_unlock6
ipset=/googlesyndication.com/warp_unlock,warp_unlock6
ipset=/googleadservices.com/warp_unlock,warp_unlock6
ipset=/idx.dev/warp_unlock,warp_unlock6
ipset=/cloudworkstations.dev/warp_unlock,warp_unlock6

# ----------------- 2. Google AI 全矩阵 (Gemini / Antigravity / AI Studio / Labs) -----------------
ipset=/gemini.google.com/warp_unlock,warp_unlock6
ipset=/antigravity.google/warp_unlock,warp_unlock6
ipset=/aistudio.google.com/warp_unlock,warp_unlock6
ipset=/makersuite.google.com/warp_unlock,warp_unlock6
ipset=/bard.google.com/warp_unlock,warp_unlock6
ipset=/deepmind.com/warp_unlock,warp_unlock6
ipset=/deepmind.google/warp_unlock,warp_unlock6
ipset=/notebooklm.google/warp_unlock,warp_unlock6
ipset=/notebooklm.google.com/warp_unlock,warp_unlock6
ipset=/generativeai.google/warp_unlock,warp_unlock6
ipset=/labs.google/warp_unlock,warp_unlock6
ipset=/ai.google/warp_unlock,warp_unlock6
ipset=/ai.google.dev/warp_unlock,warp_unlock6
ipset=/jules.google/warp_unlock,warp_unlock6
EOF

    if [ "$UNLOCK_MODE" = "full" ] || [ "$UNLOCK_MODE" = "google" ]; then
        cat >> /etc/dnsmasq.d/warp_unlock.conf << 'EOF'

# ----------------- 3. YouTube 完整影音控制面与视频流 CDN (成对分流，杜绝跨 IP 403) -----------------
ipset=/youtube.com/warp_unlock,warp_unlock6
ipset=/youtu.be/warp_unlock,warp_unlock6
ipset=/ytimg.com/warp_unlock,warp_unlock6
ipset=/yt.be/warp_unlock,warp_unlock6
ipset=/youtube-nocookie.com/warp_unlock,warp_unlock6
ipset=/youtubekids.com/warp_unlock,warp_unlock6
ipset=/youtubeeducation.com/warp_unlock,warp_unlock6
ipset=/googlevideo.com/warp_unlock,warp_unlock6

# ----------------- 4. Google Play 商店 & 安卓生态核心 CDN -----------------
ipset=/android.com/warp_unlock,warp_unlock6
ipset=/googleplay.com/warp_unlock,warp_unlock6
ipset=/gvt1.com/warp_unlock,warp_unlock6
ipset=/gvt2.com/warp_unlock,warp_unlock6
ipset=/gvt3.com/warp_unlock,warp_unlock6
ipset=/ggpht.com/warp_unlock,warp_unlock6
ipset=/app-measurement.com/warp_unlock,warp_unlock6
EOF
    fi

    if [ "$UNLOCK_MODE" = "full" ] || [ "$UNLOCK_MODE" = "lite" ]; then
        cat >> /etc/dnsmasq.d/warp_unlock.conf << 'EOF'

# ----------------- 5. OpenAI / ChatGPT & Claude 全系列 -----------------
ipset=/openai.com/warp_unlock,warp_unlock6
ipset=/chatgpt.com/warp_unlock,warp_unlock6
ipset=/oaistatic.com/warp_unlock,warp_unlock6
ipset=/oaiusercontent.com/warp_unlock,warp_unlock6
ipset=/auth0.openai.com/warp_unlock,warp_unlock6
ipset=/sora.com/warp_unlock,warp_unlock6
ipset=/livekit.cloud/warp_unlock,warp_unlock6
ipset=/claude.ai/warp_unlock,warp_unlock6
ipset=/claude.com/warp_unlock,warp_unlock6
ipset=/anthropic.com/warp_unlock,warp_unlock6
EOF
    fi

    # 先执行配置语法校验（dnsmasq --test 不占用 53 端口，先校验再停用 systemd-resolved 以防断网）
    if ! dnsmasq --test 2>/dev/null; then
        echo -e "${YELLOW}[提示] 尝试精简模式重测 Dnsmasq 配置兼容性...${NC}"
        sed -i '/,warp_unlock6/s/,warp_unlock6//' /etc/dnsmasq.d/warp_unlock.conf
        if ! dnsmasq --test 2>/dev/null; then
            echo -e "${RED}[错误] Dnsmasq 配置校验失败：${NC}"
            dnsmasq --test || true
            rm -f /etc/dnsmasq.d/warp_unlock.conf
            restore_dns_and_services 0
            return 1
        fi
    fi

    # 停用 systemd-resolved 释放 53 端口（仅在快照记录状态且配置通过校验后执行）
    if systemctl is-active --quiet systemd-resolved 2>/dev/null || systemctl is-enabled --quiet systemd-resolved 2>/dev/null; then
        systemctl stop systemd-resolved 2>/dev/null || true
        systemctl disable systemd-resolved 2>/dev/null || true
    fi

    systemctl restart dnsmasq 2>/dev/null || true
    systemctl enable dnsmasq >/dev/null 2>&1 || true

    if systemctl is-active --quiet dnsmasq; then
        chattr -i /etc/resolv.conf 2>/dev/null || true
        rm -f /etc/resolv.conf
        echo "nameserver 127.0.0.1" > /etc/resolv.conf
        chattr +i /etc/resolv.conf 2>/dev/null || true
        echo -e "${GREEN}✓ Dnsmasq 已绑定回环 (${LISTEN_ADDRS}) 并安全接管本机 DNS (分流模式: ${UNLOCK_MODE})${NC}"
        return 0
    else
        echo -e "${RED}[错误] Dnsmasq 启动失败！请执行 journalctl -u dnsmasq -n 20 检查端口冲突。${NC}"
        restore_dns_and_services 0
        return 1
    fi
}

# ---------------------------------------------------------
# 配置系统级策略路由 (独立表 51888 + 防环 + 双栈保护 + 53 透明接管)
# ---------------------------------------------------------
setup_routing_rules() {
    echo -e "\n${CYAN}[4/4] 正在配置系统底层双栈策略路由与开机守护...${NC}"

    # 持久化内核网络参数（使用松散模式 rp_filter=2，兼顾防欺骗与策略路由）
    cat > /etc/sysctl.d/99-warp-unlock.conf << 'EOF'
net.ipv4.ip_forward = 1
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
net.ipv6.conf.all.disable_ipv6 = 0
net.ipv6.conf.default.disable_ipv6 = 0
net.ipv6.conf.all.forwarding = 1
EOF
    sysctl -p /etc/sysctl.d/99-warp-unlock.conf >/dev/null 2>&1 || true

    cat > /usr/local/bin/warp-route-apply.sh << 'EOF'
#!/bin/bash
WARP_IFACE="warp0"
WARP_MARK="51888"
WARP_TABLE="51888"
WARP_WG_MARK="51889"
WARP_MANGLE_CHAIN="WARP_UNLOCK"
WARP_DNS_CHAIN="WARP_DNS_OUT"
STATE_FILE="/etc/warp-unlock/state"

UNLOCK_MODE="full"
if [ -f "$STATE_FILE" ]; then
    val=$(awk -F= '/^UNLOCK_MODE=/{print $2}' "$STATE_FILE" 2>/dev/null)
    [ -n "$val" ] && UNLOCK_MODE="$val"
fi

# 0. 应用内核转发与松散反向路径过滤（不兼容 rp_filter=2 的老内核降级为 0）
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.all.rp_filter=2 >/dev/null 2>&1 || sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.default.rp_filter=2 >/dev/null 2>&1 || sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.all.disable_ipv6=0 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.default.disable_ipv6=0 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1 || true

# 1. 创建 ipset 集合 (必须早于或同步于 dnsmasq 刷新)
ipset create warp_unlock hash:net timeout 86400 -exist || { echo "[ERROR] ipset create warp_unlock failed" >&2; exit 1; }
ipset create warp_unlock6 hash:net family inet6 timeout 86400 -exist 2>/dev/null || true

# full / google 模式下预置 Google 核心骨干网段；lite 模式仅依赖域名嗅探以免拖入高带宽视频流
if [ "$UNLOCK_MODE" = "full" ] || [ "$UNLOCK_MODE" = "google" ]; then
    for net in 142.250.0.0/15 172.217.0.0/16 216.58.192.0/19 173.194.0.0/16 74.125.0.0/16 64.233.160.0/19 66.102.0.0/20 66.249.64.0/19 108.177.0.0/17; do
        ipset add warp_unlock "$net" -exist 2>/dev/null || true
    done
    for net6 in 2607:f8b0::/32 2a00:1450::/32 2800:3f0::/32 2404:6800::/32; do
        ipset add warp_unlock6 "$net6" -exist 2>/dev/null || true
    done
fi

# 2. 清理并创建独立策略路由规则 (Table 51888，含 oif 规则以支持 --interface warp0 探测)
while ip rule del fwmark "$WARP_MARK" lookup "$WARP_TABLE" 2>/dev/null; do :; done
while ip rule del oif "$WARP_IFACE" lookup "$WARP_TABLE" 2>/dev/null; do :; done
ip rule add fwmark "$WARP_MARK" lookup "$WARP_TABLE" priority 100 || { echo "[ERROR] ip rule add fwmark failed" >&2; exit 1; }
ip rule add oif "$WARP_IFACE" lookup "$WARP_TABLE" priority 101 2>/dev/null || true
while ip -6 rule del fwmark "$WARP_MARK" lookup "$WARP_TABLE" 2>/dev/null; do :; done
while ip -6 rule del oif "$WARP_IFACE" lookup "$WARP_TABLE" 2>/dev/null; do :; done
ip -6 rule add fwmark "$WARP_MARK" lookup "$WARP_TABLE" priority 100 2>/dev/null || true
ip -6 rule add oif "$WARP_IFACE" lookup "$WARP_TABLE" priority 101 2>/dev/null || true

# 3. 启动 WireGuard warp0 隧道
wg-quick down "$WARP_IFACE" >/dev/null 2>&1 || true
WG_UP_ERR=$(wg-quick up "$WARP_IFACE" 2>&1) || {
    echo "[ERROR] wg-quick up $WARP_IFACE failed: $WG_UP_ERR" >&2
    exit 1
}

[ -d "/proc/sys/net/ipv4/conf/${WARP_IFACE}" ] && {
    sysctl -w "net.ipv4.conf.${WARP_IFACE}.rp_filter=2" >/dev/null 2>&1 || sysctl -w "net.ipv4.conf.${WARP_IFACE}.rp_filter=0" >/dev/null 2>&1 || true
}

# 主动发包触发 WireGuard 握手并探测节点连通性
PEER_KEY=$(wg show "$WARP_IFACE" peers 2>/dev/null | head -n 1)
CUR_EP=$(sed -n 's/^[[:space:]]*Endpoint[[:space:]]*=[[:space:]]*//p' /etc/wireguard/warp0.conf 2>/dev/null | head -n 1)
HANDSHAKE_OK=0
if curl -4 -s --interface "$WARP_IFACE" --max-time 2 https://1.1.1.1/cdn-cgi/trace 2>/dev/null | grep -q "^warp="; then
    HANDSHAKE_OK=1
else
    for _s in $(seq 1 3); do
        RX=$(wg show "$WARP_IFACE" transfer 2>/dev/null | awk '{print $2}')
        if [[ "$RX" =~ ^[0-9]+$ ]] && [ "$RX" -gt 0 ]; then
            HANDSHAKE_OK=1
            break
        fi
        sleep 1
    done
fi

# 若当前接入点未握手，先移除并重建 Peer 以重置内核 5s REKEY_TIMEOUT 限频，再快速轮切候选接入点
if [ "$HANDSHAKE_OK" -eq 0 ] && [ -n "$PEER_KEY" ]; then
    for ep in "162.159.192.1:2408" "162.159.193.10:2408" "162.159.192.1:500" "162.159.193.10:500" "188.114.96.1:2408" "188.114.97.1:2408"; do
        [ "$ep" = "$CUR_EP" ] && continue
        wg set "$WARP_IFACE" peer "$PEER_KEY" remove 2>/dev/null || true
        wg set "$WARP_IFACE" peer "$PEER_KEY" endpoint "$ep" allowed-ips 0.0.0.0/0,::/0 persistent-keepalive 10 2>/dev/null || true
        if curl -4 -s --interface "$WARP_IFACE" --max-time 2 https://1.1.1.1/cdn-cgi/trace 2>/dev/null | grep -q "^warp="; then
            sed -i "s|Endpoint = .*|Endpoint = $ep|" /etc/wireguard/warp0.conf
            chmod 600 /etc/wireguard/warp0.conf 2>/dev/null || true
            HANDSHAKE_OK=1
            break
        fi
        for _s in $(seq 1 2); do
            RX=$(wg show "$WARP_IFACE" transfer 2>/dev/null | awk '{print $2}')
            if [[ "$RX" =~ ^[0-9]+$ ]] && [ "$RX" -gt 0 ]; then
                sed -i "s|Endpoint = .*|Endpoint = $ep|" /etc/wireguard/warp0.conf
                chmod 600 /etc/wireguard/warp0.conf 2>/dev/null || true
                HANDSHAKE_OK=1
                break 2
            fi
            sleep 1
        done
    done
fi

# 4. 确保 51888 路由表默认出口为 warp0，并执行 IPv6 端到端活体探测
ip route flush table "$WARP_TABLE" 2>/dev/null || true
ip route replace default dev "$WARP_IFACE" table "$WARP_TABLE" || { echo "[ERROR] ip route replace table $WARP_TABLE failed" >&2; exit 1; }

IPV6_TUNNEL_OK=0
if ip -6 route show default 2>/dev/null | grep -q . && command -v ip6tables &>/dev/null && ip6tables -t nat -L >/dev/null 2>&1; then
    if ip -6 addr show dev "$WARP_IFACE" 2>/dev/null | grep -q "inet6 "; then
        ip -6 route flush table "$WARP_TABLE" 2>/dev/null || true
        if ip -6 route replace default dev "$WARP_IFACE" table "$WARP_TABLE" 2>/dev/null; then
            if curl -6 -s --interface "$WARP_IFACE" --max-time 3 "https://[2606:4700:4700::1111]/cdn-cgi/trace" 2>/dev/null | grep -q "^warp="; then
                IPV6_TUNNEL_OK=1
            else
                ip -6 route flush table "$WARP_TABLE" 2>/dev/null || true
            fi
        fi
    fi
fi

# 5. 构建 IPv4 自定义 mangle 链 (含私有网段、WireGuard FwMark 51889 与隧道端口豁免，杜绝路由环路；禁止在共享链中使用 -o 以兼容 nftables PREROUTING)
iptables -t mangle -N "$WARP_MANGLE_CHAIN" 2>/dev/null || iptables -t mangle -F "$WARP_MANGLE_CHAIN"
iptables -t mangle -A "$WARP_MANGLE_CHAIN" -d 127.0.0.0/8 -j RETURN
iptables -t mangle -A "$WARP_MANGLE_CHAIN" -d 10.0.0.0/8 -j RETURN
iptables -t mangle -A "$WARP_MANGLE_CHAIN" -d 172.16.0.0/12 -j RETURN
iptables -t mangle -A "$WARP_MANGLE_CHAIN" -d 192.168.0.0/16 -j RETURN
iptables -t mangle -A "$WARP_MANGLE_CHAIN" -d 169.254.0.0/16 -j RETURN
iptables -t mangle -A "$WARP_MANGLE_CHAIN" -d 8.8.8.8/32 -j RETURN
iptables -t mangle -A "$WARP_MANGLE_CHAIN" -d 8.8.4.4/32 -j RETURN
iptables -t mangle -A "$WARP_MANGLE_CHAIN" -d 1.1.1.1/32 -j RETURN
iptables -t mangle -A "$WARP_MANGLE_CHAIN" -d 1.0.0.1/32 -j RETURN
iptables -t mangle -A "$WARP_MANGLE_CHAIN" -m mark --mark "$WARP_WG_MARK" -j RETURN
iptables -t mangle -A "$WARP_MANGLE_CHAIN" -p udp --dport 2408 -j RETURN
iptables -t mangle -A "$WARP_MANGLE_CHAIN" -p udp --dport 500 -j RETURN
iptables -t mangle -A "$WARP_MANGLE_CHAIN" -m set --match-set warp_unlock dst -j MARK --set-mark "$WARP_MARK" || { echo "[ERROR] iptables mangle MARK failed" >&2; exit 1; }

iptables -t mangle -C OUTPUT -j "$WARP_MANGLE_CHAIN" 2>/dev/null || iptables -t mangle -I OUTPUT 1 -j "$WARP_MANGLE_CHAIN"
iptables -t mangle -C PREROUTING -j "$WARP_MANGLE_CHAIN" 2>/dev/null || iptables -t mangle -I PREROUTING 1 -j "$WARP_MANGLE_CHAIN"

# IPv4 TCPMSS 钳制、NAT MASQUERADE 与 QUIC (UDP 443) 置顶拦截
iptables -t mangle -D POSTROUTING -p tcp --tcp-flags SYN,RST SYN -o "$WARP_IFACE" -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
iptables -t mangle -A POSTROUTING -p tcp --tcp-flags SYN,RST SYN -o "$WARP_IFACE" -j TCPMSS --clamp-mss-to-pmtu

iptables -t nat -D POSTROUTING -o "$WARP_IFACE" -j MASQUERADE 2>/dev/null || true
iptables -t nat -A POSTROUTING -o "$WARP_IFACE" -j MASQUERADE || { echo "[ERROR] iptables NAT MASQUERADE failed" >&2; exit 1; }

while iptables -t filter -D FORWARD -p udp --dport 443 -m set --match-set warp_unlock dst -j REJECT --reject-with icmp-port-unreachable 2>/dev/null; do :; done
iptables -t filter -I FORWARD 1 -p udp --dport 443 -m set --match-set warp_unlock dst -j REJECT --reject-with icmp-port-unreachable
while iptables -t filter -D OUTPUT -p udp --dport 443 -m set --match-set warp_unlock dst -j REJECT --reject-with icmp-port-unreachable 2>/dev/null; do :; done
iptables -t filter -I OUTPUT 1 -p udp --dport 443 -m set --match-set warp_unlock dst -j REJECT --reject-with icmp-port-unreachable

# 6. 构建 IPv6 双栈分流或置顶阻断防泄漏
if command -v ip6tables &>/dev/null; then
    while ip6tables -t mangle -D OUTPUT -j "$WARP_MANGLE_CHAIN" 2>/dev/null; do :; done
    while ip6tables -t mangle -D PREROUTING -j "$WARP_MANGLE_CHAIN" 2>/dev/null; do :; done
    ip6tables -t mangle -F "$WARP_MANGLE_CHAIN" 2>/dev/null || true
    ip6tables -t mangle -X "$WARP_MANGLE_CHAIN" 2>/dev/null || true
    while ip6tables -t filter -D FORWARD -m set --match-set warp_unlock6 dst -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null; do :; done
    while ip6tables -t filter -D OUTPUT -m set --match-set warp_unlock6 dst -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null; do :; done
    while ip6tables -t filter -D FORWARD -p udp --dport 443 -m set --match-set warp_unlock6 dst -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null; do :; done
    while ip6tables -t filter -D OUTPUT -p udp --dport 443 -m set --match-set warp_unlock6 dst -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null; do :; done
    while ip6tables -t mangle -D POSTROUTING -p tcp --tcp-flags SYN,RST SYN -o "$WARP_IFACE" -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null; do :; done
    while ip6tables -t nat -D POSTROUTING -o "$WARP_IFACE" -j MASQUERADE 2>/dev/null; do :; done

    if [ "$IPV6_TUNNEL_OK" -eq 1 ]; then
        ip6tables -t mangle -N "$WARP_MANGLE_CHAIN" 2>/dev/null || ip6tables -t mangle -F "$WARP_MANGLE_CHAIN"
        ip6tables -t mangle -A "$WARP_MANGLE_CHAIN" -d ::1/128 -j RETURN
        ip6tables -t mangle -A "$WARP_MANGLE_CHAIN" -d fc00::/7 -j RETURN
        ip6tables -t mangle -A "$WARP_MANGLE_CHAIN" -d fe80::/10 -j RETURN
        ip6tables -t mangle -A "$WARP_MANGLE_CHAIN" -d 2001:4860:4860::8888/128 -j RETURN
        ip6tables -t mangle -A "$WARP_MANGLE_CHAIN" -d 2001:4860:4860::8844/128 -j RETURN
        ip6tables -t mangle -A "$WARP_MANGLE_CHAIN" -d 2606:4700:4700::1111/128 -j RETURN
        ip6tables -t mangle -A "$WARP_MANGLE_CHAIN" -d 2606:4700:4700::1001/128 -j RETURN
        ip6tables -t mangle -A "$WARP_MANGLE_CHAIN" -m mark --mark "$WARP_WG_MARK" -j RETURN
        ip6tables -t mangle -A "$WARP_MANGLE_CHAIN" -p udp --dport 2408 -j RETURN
        ip6tables -t mangle -A "$WARP_MANGLE_CHAIN" -p udp --dport 500 -j RETURN
        ip6tables -t mangle -A "$WARP_MANGLE_CHAIN" -m set --match-set warp_unlock6 dst -j MARK --set-mark "$WARP_MARK"

        ip6tables -t mangle -I OUTPUT 1 -j "$WARP_MANGLE_CHAIN"
        ip6tables -t mangle -I PREROUTING 1 -j "$WARP_MANGLE_CHAIN"
        ip6tables -t mangle -A POSTROUTING -p tcp --tcp-flags SYN,RST SYN -o "$WARP_IFACE" -j TCPMSS --clamp-mss-to-pmtu
        ip6tables -t nat -A POSTROUTING -o "$WARP_IFACE" -j MASQUERADE
        ip6tables -t filter -I FORWARD 1 -p udp --dport 443 -m set --match-set warp_unlock6 dst -j REJECT --reject-with icmp6-port-unreachable
        ip6tables -t filter -I OUTPUT 1 -p udp --dport 443 -m set --match-set warp_unlock6 dst -j REJECT --reject-with icmp6-port-unreachable
    else
        # 若宿主机内核不支持 ip6table_nat 或隧道 IPv6 探测失败，置顶拒绝目标 IPv6 迫使客户端毫秒级回落 IPv4 走 WARP，杜绝原生 IPv6 泄漏
        ip6tables -t filter -I FORWARD 1 -m set --match-set warp_unlock6 dst -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null || true
        ip6tables -t filter -I OUTPUT 1 -m set --match-set warp_unlock6 dst -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null || true
    fi
fi

# 7. 安全透明接管本机直连 53 端口 DNS 请求（避免全局 ps 匹配容器进程，同时兼容拦截缓存的 127.0.0.53）
DNSMASQ_UID=""
DNSMASQ_CFG_USER=$(awk -F= '/^[[:space:]]*user=/{print $2; exit}' /etc/dnsmasq.d/warp_unlock.conf 2>/dev/null)
if [ -n "$DNSMASQ_CFG_USER" ]; then
    DNSMASQ_UID=$(id -u "$DNSMASQ_CFG_USER" 2>/dev/null || true)
fi
if [ -z "$DNSMASQ_UID" ]; then
    DM_MAIN_PID=$(systemctl show -p MainPID --value dnsmasq 2>/dev/null || true)
    if [[ "$DM_MAIN_PID" =~ ^[0-9]+$ ]] && [ "$DM_MAIN_PID" -gt 1 ] && [ -r "/proc/${DM_MAIN_PID}/status" ]; then
        DNSMASQ_UID=$(awk '/^Uid:/{print $3; exit}' "/proc/${DM_MAIN_PID}/status" 2>/dev/null || true)
    fi
fi
if [ -z "$DNSMASQ_UID" ] && id -u dnsmasq &>/dev/null; then
    DNSMASQ_UID=$(id -u dnsmasq 2>/dev/null || true)
fi

if [[ "$DNSMASQ_UID" =~ ^[0-9]+$ ]] && [ "$DNSMASQ_UID" -gt 0 ]; then
    iptables -t nat -N "$WARP_DNS_CHAIN" 2>/dev/null || iptables -t nat -F "$WARP_DNS_CHAIN"
    if iptables -t nat -A "$WARP_DNS_CHAIN" -m owner --uid-owner "$DNSMASQ_UID" -j RETURN 2>/dev/null; then
        iptables -t nat -A "$WARP_DNS_CHAIN" -d 127.0.0.1/32 -j RETURN
        iptables -t nat -A "$WARP_DNS_CHAIN" -m mark --mark "$WARP_WG_MARK" -j RETURN
        iptables -t nat -A "$WARP_DNS_CHAIN" -p udp --dport 53 -j REDIRECT --to-ports 53
        iptables -t nat -A "$WARP_DNS_CHAIN" -p tcp --dport 53 -j REDIRECT --to-ports 53
        iptables -t nat -C OUTPUT -j "$WARP_DNS_CHAIN" 2>/dev/null || iptables -t nat -I OUTPUT 1 -j "$WARP_DNS_CHAIN"
    else
        iptables -t nat -F "$WARP_DNS_CHAIN" 2>/dev/null || true
        iptables -t nat -X "$WARP_DNS_CHAIN" 2>/dev/null || true
    fi

    if command -v ip6tables &>/dev/null && ip -6 addr show dev lo 2>/dev/null | grep -q "::1" && ip6tables -t nat -L >/dev/null 2>&1; then
        ip6tables -t nat -N "$WARP_DNS_CHAIN" 2>/dev/null || ip6tables -t nat -F "$WARP_DNS_CHAIN"
        if ip6tables -t nat -A "$WARP_DNS_CHAIN" -m owner --uid-owner "$DNSMASQ_UID" -j RETURN 2>/dev/null; then
            ip6tables -t nat -A "$WARP_DNS_CHAIN" -d ::1/128 -j RETURN
            ip6tables -t nat -A "$WARP_DNS_CHAIN" -m mark --mark "$WARP_WG_MARK" -j RETURN
            ip6tables -t nat -A "$WARP_DNS_CHAIN" -p udp --dport 53 -j REDIRECT --to-ports 53
            ip6tables -t nat -A "$WARP_DNS_CHAIN" -p tcp --dport 53 -j REDIRECT --to-ports 53
            ip6tables -t nat -C OUTPUT -j "$WARP_DNS_CHAIN" 2>/dev/null || ip6tables -t nat -I OUTPUT 1 -j "$WARP_DNS_CHAIN"
        else
            ip6tables -t nat -F "$WARP_DNS_CHAIN" 2>/dev/null || true
            ip6tables -t nat -X "$WARP_DNS_CHAIN" 2>/dev/null || true
        fi
    fi
fi

# 若 dnsmasq 已在运行，优先向其主进程发送 SIGHUP 热重载缓存，避免 53 端口短暂中断
if systemctl is-active --quiet dnsmasq 2>/dev/null; then
    DM_MAIN_PID=$(systemctl show -p MainPID --value dnsmasq 2>/dev/null || true)
    if [[ "$DM_MAIN_PID" =~ ^[0-9]+$ ]] && [ "$DM_MAIN_PID" -gt 1 ]; then
        kill -HUP "$DM_MAIN_PID" 2>/dev/null || systemctl reload-or-restart dnsmasq 2>/dev/null || true
    else
        systemctl reload-or-restart dnsmasq 2>/dev/null || true
    fi
fi
EOF
    chmod +x /usr/local/bin/warp-route-apply.sh

    if ! /usr/local/bin/warp-route-apply.sh; then
        echo -e "${RED}[错误] 策略路由初始化失败！${NC}"
        return 1
    fi

    # 注册 systemd 开机自启（优先于 dnsmasq，在网络就绪后拉起）
    cat > /etc/systemd/system/warp-unlock.service << 'EOF'
[Unit]
Description=WARP Dynamic Unlock Routing Service
After=network-online.target
Wants=network-online.target
Before=dnsmasq.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/warp-route-apply.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF

    # 生成自愈守护脚本与 systemd timer（应对防火墙重载或节点抖动）
    cat > /usr/local/bin/warp-watchdog.sh << 'EOF'
#!/bin/bash
[ -f /etc/wireguard/warp0.conf ] || exit 0

LOCK_FILE="/run/warp-unlock.lock"
[ -w /run ] || LOCK_FILE="/tmp/warp-unlock.lock"
if command -v flock &>/dev/null; then
    exec 9>"$LOCK_FILE"
    flock -n 9 || exit 0
fi

WARP_IFACE="warp0"
WARP_TABLE="51888"
WARP_MANGLE_CHAIN="WARP_UNLOCK"

if ! systemctl is-active --quiet dnsmasq 2>/dev/null; then
    systemctl restart dnsmasq 2>/dev/null || true
fi

if ! ip link show "$WARP_IFACE" &>/dev/null || \
   ! ip rule show 2>/dev/null | grep -q "lookup ${WARP_TABLE}" || \
   ! iptables -t mangle -C OUTPUT -j "$WARP_MANGLE_CHAIN" 2>/dev/null; then
    /usr/local/bin/warp-route-apply.sh >/dev/null 2>&1 || true
    exit 0
fi

probe_warp() {
    curl -4 -s --interface "$WARP_IFACE" --max-time 4 https://1.1.1.1/cdn-cgi/trace 2>/dev/null | grep -q "^warp=" && return 0
    curl -4 -s --interface "$WARP_IFACE" --max-time 4 https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null | grep -q "^warp=" && return 0
    return 1
}

if probe_warp; then
    exit 0
fi

sleep 2
if probe_warp; then
    exit 0
fi

PEER_KEY=$(wg show "$WARP_IFACE" peers 2>/dev/null | head -n 1)
CUR_EP=$(sed -n 's/^[[:space:]]*Endpoint[[:space:]]*=[[:space:]]*//p' /etc/wireguard/warp0.conf 2>/dev/null | head -n 1)
if [ -n "$PEER_KEY" ]; then
    for ep in "162.159.192.1:2408" "162.159.193.10:2408" "162.159.192.1:500" "162.159.193.10:500" "188.114.96.1:2408" "188.114.97.1:2408"; do
        [ "$ep" = "$CUR_EP" ] && continue
        wg set "$WARP_IFACE" peer "$PEER_KEY" remove 2>/dev/null || true
        wg set "$WARP_IFACE" peer "$PEER_KEY" endpoint "$ep" allowed-ips 0.0.0.0/0,::/0 persistent-keepalive 10 2>/dev/null || true
        if probe_warp; then
            sed -i "s|Endpoint = .*|Endpoint = $ep|" /etc/wireguard/warp0.conf
            chmod 600 /etc/wireguard/warp0.conf 2>/dev/null || true
            exit 0
        fi
    done
fi

/usr/local/bin/warp-route-apply.sh >/dev/null 2>&1 || true
EOF
    chmod +x /usr/local/bin/warp-watchdog.sh

    cat > /etc/systemd/system/warp-watchdog.service << 'EOF'
[Unit]
Description=WARP Unlock Self-Healing Watchdog
After=warp-unlock.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/warp-watchdog.sh
EOF

    cat > /etc/systemd/system/warp-watchdog.timer << 'EOF'
[Unit]
Description=Run WARP Unlock Watchdog Periodically

[Timer]
OnBootSec=2min
OnUnitActiveSec=3min
AccuracySec=30s

[Install]
WantedBy=timers.target
EOF

    systemctl daemon-reload
    systemctl enable warp-unlock.service >/dev/null 2>&1
    systemctl enable --now warp-watchdog.timer >/dev/null 2>&1 || true
    echo -e "${GREEN}✓ 双栈策略路由与自愈守护配置完成 (Table: ${WARP_TABLE}, FwMark: ${WARP_MARK}, Watchdog: 3min)${NC}"
    return 0
}

# ---------------------------------------------------------
# 核心功能：原子化换新 WARP 出口 IP（先注册激活新凭证，成功后再切换注销旧设备）
# 返回值: 0 成功; 1 失败; 2 触发 429 限流
# ---------------------------------------------------------
refresh_warp_ip() {
    echo -e "\n${CYAN}>>> 正在执行 WARP 出口 IP 原子换新 (先校验新凭证 -> 再注销旧设备并切换)...${NC}"

    local OLD_IP=""
    if ip link show "$WARP_IFACE" &>/dev/null; then
        OLD_IP=$(curl -4 -s --interface "$WARP_IFACE" --max-time 4 https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null | grep "^ip=" | cut -d= -f2)
        [ -n "$OLD_IP" ] && echo -e "当前旧出口 IP: ${YELLOW}${OLD_IP}${NC}"
    fi

    # 优先沿用或轮换已验证的 2408 黄金接入点，避免盲抽易被阻断的 500 端口导致假死
    local CUR_EP="" TARGET_EP=""
    [ -f /etc/wireguard/warp0.conf ] && CUR_EP=$(sed -n 's/^[[:space:]]*Endpoint[[:space:]]*=[[:space:]]*//p' /etc/wireguard/warp0.conf 2>/dev/null | head -n 1)
    if [ "$CUR_EP" = "162.159.192.1:2408" ]; then
        TARGET_EP="162.159.193.10:2408"
    elif [ "$CUR_EP" = "162.159.193.10:2408" ]; then
        TARGET_EP="162.159.192.1:2408"
    elif [ -n "$CUR_EP" ]; then
        TARGET_EP="$CUR_EP"
    else
        TARGET_EP="${WARP_ENDPOINTS[0]}"
    fi

    # 步骤 1: 先向 Cloudflare 注册并激活全新设备（失败时绝不触碰现有可用配置！）
    echo -e "${CYAN}正在向 Cloudflare 注册并激活新设备凭证 (Endpoint: ${TARGET_EP})...${NC}"
    register_warp_device "$TARGET_EP"
    local rc=$?
    if [ $rc -ne 0 ]; then
        echo -e "${YELLOW}⚠ 新设备注册未成功，已完整保留现有 WARP 配置不变。${NC}"
        return $rc
    fi

    # 保存旧设备信息用于后续注销
    local OLD_ID="" OLD_TOKEN="" OLD_API_VER="v0a2158"
    if [ -f /etc/wireguard/warp-account.conf ]; then
        OLD_ID=$(awk -F= '/^DEV_ID=/{print $2}' /etc/wireguard/warp-account.conf 2>/dev/null)
        OLD_TOKEN=$(awk -F= '/^TOKEN=/{print $2}' /etc/wireguard/warp-account.conf 2>/dev/null)
        local SAVED_VER
        SAVED_VER=$(awk -F= '/^API_VER=/{print $2}' /etc/wireguard/warp-account.conf 2>/dev/null)
        [ -n "$SAVED_VER" ] && OLD_API_VER="$SAVED_VER"
    fi

    # 步骤 2: 安全停用当前隧道并写入新凭证
    wg-quick down "$WARP_IFACE" >/dev/null 2>&1 || true
    if [ -n "$OLD_ID" ] && [ -n "$OLD_TOKEN" ]; then
        echo -e "${YELLOW}正在向 Cloudflare 注销旧设备 (${OLD_ID:0:8}...) 释放旧绑定...${NC}"
        curl -4 -s -m 4 -X DELETE -H "Authorization: Bearer $OLD_TOKEN" \
            "https://api.cloudflareclient.com/${OLD_API_VER}/reg/$OLD_ID" >/dev/null 2>&1 || true
    fi

    write_warp_configs
    sleep 1

    # 步骤 3: 拉起新隧道并刷新路由表（打印实时进度，禁止全静默）
    echo -e "${CYAN}正在重建 WireGuard 隧道并刷新双栈策略路由...${NC}"
    if [ -x /usr/local/bin/warp-route-apply.sh ]; then
        local APPLY_ERR
        if ! APPLY_ERR=$(/usr/local/bin/warp-route-apply.sh 2>&1); then
            echo -e "${YELLOW}[提示] 策略路由重建输出: ${APPLY_ERR}${NC}"
            wg-quick up "$WARP_IFACE" >/dev/null 2>&1 || true
        fi
    else
        wg-quick up "$WARP_IFACE" >/dev/null 2>&1
        curl -4 -s --interface "$WARP_IFACE" --max-time 3 https://1.1.1.1/cdn-cgi/trace >/dev/null 2>&1 || true
    fi

    # 步骤 4: 验收新出口 IP 与双栈 Google 地区
    echo -e "${CYAN}正在验收新隧道双栈出口与 Google 地区定位...${NC}"
    local NEW_TRACE NEW_IP NEW_LOC NEW_GOOGLE_PAGE NEW_GLOC NEW_GLOC6=""
    NEW_TRACE=$(curl -4 -s --interface "$WARP_IFACE" --max-time 5 https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null)
    NEW_IP=$(echo "$NEW_TRACE" | grep "^ip=" | cut -d= -f2)
    NEW_LOC=$(echo "$NEW_TRACE" | grep "^loc=" | cut -d= -f2)
    NEW_GOOGLE_PAGE=$(curl -4 -sL --interface "$WARP_IFACE" --max-time 5 -H "Accept-Language: en-US,en" https://www.google.com 2>/dev/null)
    NEW_GLOC=$(parse_google_geo "$NEW_GOOGLE_PAGE")
    [ -z "$NEW_GLOC" ] && NEW_GLOC=$(parse_google_geo_alt "$NEW_GOOGLE_PAGE")

    if ip -6 route show table "$WARP_TABLE" 2>/dev/null | grep -q "dev $WARP_IFACE"; then
        local NEW_GOOGLE_PAGE6
        NEW_GOOGLE_PAGE6=$(curl -6 -sL --interface "$WARP_IFACE" --max-time 5 -H "Accept-Language: en-US,en" https://www.google.com 2>/dev/null)
        NEW_GLOC6=$(parse_google_geo "$NEW_GOOGLE_PAGE6")
        [ -z "$NEW_GLOC6" ] && NEW_GLOC6=$(parse_google_geo_alt "$NEW_GOOGLE_PAGE6")
    fi

    echo "--------------------------------------------------------"
    echo -e "刷新前旧出口 IP: ${YELLOW}${OLD_IP:-未知}${NC}"
    echo -e "刷新后新出口 IP: ${GREEN}${NEW_IP:-获取失败}${NC}"
    echo -e "Cloudflare 地区: [${GREEN}${NEW_LOC:-未知}${NC}]"
    echo -e "Google 定位 v4/v6: [${GREEN}${NEW_GLOC:-未知}${NC}/${GREEN}${NEW_GLOC6:--}${NC}]"
    echo "--------------------------------------------------------"

    if [ -n "$NEW_IP" ] && [ "$NEW_IP" != "$OLD_IP" ]; then
        echo -e "${GREEN}✓ 出口 IP 原子换新成功！${NC}"
    elif [ -n "$NEW_IP" ]; then
        echo -e "${YELLOW}✓ 账号已轮换重建 (Anycast 出口 IP: ${NEW_IP})${NC}"
    else
        echo -e "${RED}✗ 新隧道暂未获取到出口 IP，请检查节点握手状态。${NC}"
        return 1
    fi
    return 0
}

# ---------------------------------------------------------
# 核心功能：自动规避受限地区 (CN / RU / HK / MO / BY / IR 等)
# ---------------------------------------------------------
is_restricted_country_code() {
    case "$1" in
        CN|CHN|RU|RUS|HK|HKG|MO|MAC|BY|BLR|IR|IRN|KP|PRK|SY|SYR|CU|CUB)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

ensure_clean_warp_region() {
    detect_default_ifaces
    echo -e "\n${CYAN}正在验证 WARP 出口归属并自动规避受限地区 (CN/RU/HK 等)...${NC}"

    # 探测 VPS 原生所在的 Cloudflare Anycast PoP，避免在 HK 物理机房死循环刷区
    local VPS_CF_LOC=""
    VPS_CF_LOC=$(curl -s -4 $DEFAULT_IFACE_ARG --max-time 4 https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null | grep "^loc=" | cut -d= -f2)

    local max_retries=3
    local retry_count=0

    while [ $retry_count -le $max_retries ]; do
        local TRACE_INFO WARP_IP CF_LOC YT_TEST CUR_REGION GOOGLE_PAGE GOOGLE_LOC GOOGLE_PAGE6 GOOGLE_LOC6=""
        TRACE_INFO=$(curl -4 -s --interface "$WARP_IFACE" --max-time 6 https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null)
        WARP_IP=$(echo "$TRACE_INFO" | grep "^ip=" | cut -d= -f2)
        CF_LOC=$(echo "$TRACE_INFO" | grep "^loc=" | cut -d= -f2)

        YT_TEST=$(curl -4 -sSL --interface "$WARP_IFACE" --max-time 7 \
            -H "Accept-Language: en" \
            -b "YSC=BiCUU3-5Gdk; CONSENT=YES+cb.20220301-11-p0.en+FX+700; GPS=1; VISITOR_INFO1_LIVE=4VwPMkB7W5A; PREF=tz=Asia.Shanghai" \
            "https://www.youtube.com/premium" 2>/dev/null)
        CUR_REGION=$(parse_yt_region "$YT_TEST")

        GOOGLE_PAGE=$(curl -4 -sL --interface "$WARP_IFACE" --max-time 6 \
            -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36" \
            -H "Accept-Language: en-US,en" \
            "https://www.google.com" 2>/dev/null)
        GOOGLE_LOC=$(parse_google_geo "$GOOGLE_PAGE")
        [ -z "$GOOGLE_LOC" ] && GOOGLE_LOC=$(parse_google_geo_alt "$GOOGLE_PAGE")

        local CF_LOC6=""
        if ip -6 route show table "$WARP_TABLE" 2>/dev/null | grep -q "dev $WARP_IFACE"; then
            CF_LOC6=$(curl -6 -s --interface "$WARP_IFACE" --max-time 4 "https://[2606:4700:4700::1111]/cdn-cgi/trace" 2>/dev/null | grep "^loc=" | cut -d= -f2)
            GOOGLE_PAGE6=$(curl -6 -sL --interface "$WARP_IFACE" --max-time 6 \
                -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36" \
                -H "Accept-Language: en-US,en" \
                "https://www.google.com" 2>/dev/null)
            GOOGLE_LOC6=$(parse_google_geo "$GOOGLE_PAGE6")
            [ -z "$GOOGLE_LOC6" ] && GOOGLE_LOC6=$(parse_google_geo_alt "$GOOGLE_PAGE6")
        fi

        echo -e "[探测] 出口 IP: ${CYAN}${WARP_IP:-未知}${NC} | CF v4/v6: [${CF_LOC:-未知}/${CF_LOC6:--}] | YT: [${CUR_REGION:-未知}] | Google v4/v6: [${GOOGLE_LOC:-未知}/${GOOGLE_LOC6:--}]"

        local IS_RESTRICTED=0
        local IPV4_GOOGLE_BAD=0
        local IPV6_GOOGLE_CLEAN=0

        if is_restricted_country_code "$GOOGLE_LOC"; then
            IPV4_GOOGLE_BAD=1
        fi
        if [ -n "$GOOGLE_LOC6" ] && ! is_restricted_country_code "$GOOGLE_LOC6"; then
            IPV6_GOOGLE_CLEAN=1
        fi

        if [ -z "$WARP_IP" ] || is_restricted_country_code "$CF_LOC" || is_restricted_country_code "$CF_LOC6" || is_restricted_country_code "$CUR_REGION"; then
            IS_RESTRICTED=1
        elif [ "$IPV4_GOOGLE_BAD" -eq 1 ] && [ "$IPV6_GOOGLE_CLEAN" -eq 0 ]; then
            IS_RESTRICTED=1
        elif [ "$IPV4_GOOGLE_BAD" -eq 1 ] && [ "$IPV6_GOOGLE_CLEAN" -eq 1 ]; then
            # 亚太/新加坡 WARP 共享 IPv4 常被标 CHN，但每设备独立 /128 IPv6 干净；首次仅快试换一次，仍相同则直接使用干净 IPv6 出口
            if [ "$retry_count" -eq 0 ]; then
                echo -e "${YELLOW}[提示] 当前机房共享 IPv4 Google 定位为 [${GOOGLE_LOC}]，但 WARP 独立 IPv6 定位干净 [${GOOGLE_LOC6}]，尝试换号 1 次以检测是否有更优 IPv4...${NC}"
                IS_RESTRICTED=1
            else
                echo -e "${GREEN}✓ 已锁定可用双栈 WARP 出口 (CF: [${CF_LOC}], YT: [${CUR_REGION:-US}], 独立 IPv6 Google 定位: [${GOOGLE_LOC6}])${NC}"
                echo -e "${CYAN}  说明：该地区免费 WARP 共享 IPv4 (${WARP_IP}) 普遍被 Google 标为 ${GOOGLE_LOC}，双栈环境下将自动优先经由干净的 WARP IPv6 访问 Google！${NC}"
                return 0
            fi
        fi

        if [ $IS_RESTRICTED -eq 0 ]; then
            echo -e "${GREEN}✓ 成功锁定可用 WARP 出口 IP: ${WARP_IP} (地区: [${CF_LOC:-${CUR_REGION:-未知}}])${NC}"
            return 0
        fi

        # 若 VPS 物理位置本身在香港且分配 HK 出口，提醒 Anycast 特性并减少无效重试
        if [ "$VPS_CF_LOC" = "HK" ] && { [ "$CF_LOC" = "HK" ] || [ "$CUR_REGION" = "HK" ]; } && [ $retry_count -ge 1 ]; then
            echo -e "${YELLOW}⚠ 说明：Cloudflare WARP 为就近 Anycast 接入，香港机房 VPS 分配到的 WARP 出口通常仍为香港 (HK)，${NC}"
            echo -e "${YELLOW}  可正常消除 YouTube/Google 送中，但 Gemini/ChatGPT 仍需搭配美/日/新/欧等地区 VPS 节点。${NC}"
            return 0
        fi

        if [ $retry_count -ge $max_retries ]; then
            break
        fi

        ((retry_count++))
        echo -e "${YELLOW}[尝试 $retry_count/$max_retries] 当前出口受限或不可达，等待 1 秒后执行原子换新...${NC}"
        sleep 1
        refresh_warp_ip
        local rc=$?
        if [ $rc -eq 2 ]; then
            if [ "$IPV6_GOOGLE_CLEAN" -eq 1 ]; then
                echo -e "${GREEN}⚠ 触发 API 429 限流，保留当前可用的 WARP IPv6 干净出口 ([${GOOGLE_LOC6}])。${NC}"
                return 0
            fi
            echo -e "${YELLOW}⚠ 触发 Cloudflare API 限流，已停止继续刷新以保护账户与当前隧道。${NC}"
            return 1
        fi
    done

    echo -e "${YELLOW}⚠ 已达自动重试上限，当前 WARP 出口 IP: ${WARP_IP:-未知} (CF: [${CF_LOC:-未知}], YT: [${CUR_REGION:-未知}])${NC}"
    return 1
}

# ---------------------------------------------------------
# 真实端到端验收测试（禁止假阳性报绿）
# ---------------------------------------------------------
test_unlock_status() {
    load_state_file
    echo -e "\n${CYAN}正在执行真实链路端到端验证 (Dnsmasq -> Ipset -> FwMark -> ${WARP_IFACE})...${NC}"

    if ! ip link show "$WARP_IFACE" &>/dev/null; then
        echo -e "${RED}[失败] WireGuard 网卡 ${WARP_IFACE} 不存在，WARP 未运行！${NC}"
        return 1
    fi

    # 0. 检查隧道握手与真实出口
    curl -4 -s --interface "$WARP_IFACE" --max-time 3 https://1.1.1.1/cdn-cgi/trace >/dev/null 2>&1 || true
    local RX_BYTES
    RX_BYTES=$(wg show "$WARP_IFACE" transfer 2>/dev/null | awk '{print $2}')
    if [[ ! "$RX_BYTES" =~ ^[0-9]+$ ]] || [ "$RX_BYTES" -eq 0 ]; then
        echo -e "${RED}✗ WireGuard 隧道尚未建立有效握手 (RX=0)，后续流量无法转发！${NC}"
        return 1
    fi

    local CF_TRACE WARP_STATUS WARP_IP CF_LOC
    CF_TRACE=$(curl -4 -s --interface "$WARP_IFACE" --max-time 6 https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null)
    WARP_STATUS=$(echo "$CF_TRACE" | grep "^warp=" | cut -d= -f2)
    WARP_IP=$(echo "$CF_TRACE" | grep "^ip=" | cut -d= -f2)
    CF_LOC=$(echo "$CF_TRACE" | grep "^loc=" | cut -d= -f2)

    if [ -z "$WARP_IP" ] || { [ "$WARP_STATUS" != "on" ] && [ "$WARP_STATUS" != "plus" ]; }; then
        echo -e "${RED}✗ WARP 隧道未正常激活或无法访问外网 (warp=${WARP_STATUS:-none}, ip=${WARP_IP:-none})${NC}"
        return 1
    fi
    echo -e "${GREEN}✓ WireGuard 隧道连通正常 (RX: ${RX_BYTES} B, 出口: ${WARP_IP}, 地区: [${CF_LOC:-未知}], warp=${WARP_STATUS})${NC}"

    # 1. 验证 Dnsmasq 与分流真实路径（不传 --interface warp0，完全走系统 DNS + ipset + fwmark）
    if ! systemctl is-active --quiet dnsmasq 2>/dev/null; then
        echo -e "${YELLOW}[警告] dnsmasq 服务未处于 active 状态，动态域名分流可能未生效！${NC}"
    fi

    # 验证 YouTube (full / google 模式验证；不强行 -4，走真实双栈 Happy Eyeballs 路径)
    local YT_RES="" YT_CODE="" YT_REG=""
    if [ "$UNLOCK_MODE" != "lite" ]; then
        YT_RES=$(curl -sSL --max-time 8 -w "\n__HTTP_CODE__:%{http_code}" \
            -H "Accept-Language: en" \
            -b "YSC=BiCUU3-5Gdk; CONSENT=YES+cb.20220301-11-p0.en+FX+700; GPS=1; VISITOR_INFO1_LIVE=4VwPMkB7W5A; PREF=tz=Asia.Shanghai" \
            "https://www.youtube.com/premium" 2>/dev/null)
        YT_CODE=$(echo "$YT_RES" | awk -F: '/^__HTTP_CODE__:/{print $2}' | tail -n 1)
        YT_RES=$(echo "$YT_RES" | sed '/^__HTTP_CODE__:/d')
        YT_REG=$(parse_yt_region "$YT_RES")
    fi

    # 验证 Google 搜索 (真实双栈链路)
    local GOOGLE_RAW GOOGLE_CODE GOOGLE_BODY GOOGLE_GEO
    GOOGLE_RAW=$(curl -sSL --max-time 8 -w "\n__HTTP_CODE__:%{http_code}" \
        -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36" \
        -H "Accept-Language: en-US,en" \
        "https://www.google.com/ncr" 2>/dev/null)
    GOOGLE_CODE=$(echo "$GOOGLE_RAW" | awk -F: '/^__HTTP_CODE__:/{print $2}' | tail -n 1)
    GOOGLE_BODY=$(echo "$GOOGLE_RAW" | sed '/^__HTTP_CODE__:/d')
    GOOGLE_GEO=$(parse_google_geo "$GOOGLE_BODY")
    [ -z "$GOOGLE_GEO" ] && GOOGLE_GEO=$(parse_google_geo_alt "$GOOGLE_BODY")

    # 验证 Gemini (真实双栈链路, 默认设为失败 0)
    local GEMINI_RAW GEMINI_CODE GEMINI_BODY GEMINI_OK=0
    GEMINI_RAW=$(curl -sSL --max-time 8 -w "\n__HTTP_CODE__:%{http_code}" \
        -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36" \
        -H "Accept-Language: en-US,en" \
        "https://gemini.google.com" 2>/dev/null)
    GEMINI_CODE=$(echo "$GEMINI_RAW" | awk -F: '/^__HTTP_CODE__:/{print $2}' | tail -n 1)
    GEMINI_BODY=$(echo "$GEMINI_RAW" | sed '/^__HTTP_CODE__:/d')
    if [[ "$GEMINI_CODE" =~ ^(200|301|302|307|308)$ ]] && [ -n "$GEMINI_BODY" ]; then
        if ! echo "$GEMINI_BODY" | grep -qiE "not supported in your country|country_unavailable|not available in your region|isn't available"; then
            GEMINI_OK=1
        fi
    fi

    # 验证 OpenAI / ChatGPT (full / lite 模式验证；google 模式仅接管谷歌系)
    local CHATGPT_CODE=""
    if [ "$UNLOCK_MODE" != "google" ]; then
        CHATGPT_CODE=$(curl -s -o /dev/null -w "%{http_code}" -L --max-time 8 \
            -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36" \
            "https://chatgpt.com" 2>/dev/null)
    fi

    # 验证防火墙规则命中数 (证明确实走了 warp_unlock 分流链)
    local MANGLE_PKTS
    MANGLE_PKTS=$(iptables -t mangle -L "$WARP_MANGLE_CHAIN" -v -n -x 2>/dev/null | awk '/match-set warp_unlock/{print $1; exit}')

    # 双栈 IPv6 防泄漏检查（仅在宿主具备全局 IPv6 时检测）
    local IPV6_STATUS="未启用宿主 IPv6"
    detect_default_ifaces
    if [ -n "$DEFAULT_IFACE6_ARG" ]; then
        if ip -6 route show table "$WARP_TABLE" 2>/dev/null | grep -q "dev $WARP_IFACE" && ip6tables -t nat -L >/dev/null 2>&1; then
            local YT6_RES YT6_REG
            YT6_RES=$(curl -sSL -6 --max-time 6 -H "Accept-Language: en" \
                -b "YSC=BiCUU3-5Gdk; CONSENT=YES+cb.20220301-11-p0.en+FX+700; GPS=1; VISITOR_INFO1_LIVE=4VwPMkB7W5A; PREF=tz=Asia.Shanghai" \
                "https://www.youtube.com/premium" 2>/dev/null)
            YT6_REG=$(parse_yt_region "$YT6_RES")
            if echo "$YT6_RES" | grep -q "www.google.cn" || [ "$YT6_REG" = "CN" ]; then
                IPV6_STATUS="警告: IPv6 仍显示送中 [CN]"
            elif is_restricted_country_code "$YT6_REG"; then
                IPV6_STATUS="双栈 WARP 接管但归属受限区 (YT IPv6: [${YT6_REG}])"
            elif [ -n "$YT6_REG" ]; then
                IPV6_STATUS="双栈 WARP 接管正常 (YT IPv6: [${YT6_REG}])"
            else
                IPV6_STATUS="IPv6 隧道已建但探测超时/未提取地区"
            fi
        else
            if curl -sI -6 --max-time 3 "https://www.google.com/ncr" >/dev/null 2>&1; then
                IPV6_STATUS="警告: 检测到目标 IPv6 仍可直连（可能存在泄漏）"
            else
                IPV6_STATUS="已安全阻断目标 IPv6 并回落 IPv4 走 WARP（零泄漏）"
            fi
        fi
    fi

    local CRITICAL_FAIL=0
    echo "========================================================"
    echo -e "              真实链路解锁与防泄漏验收报告              "
    echo "========================================================"

    if [ "$UNLOCK_MODE" = "lite" ]; then
        echo -e "YouTube Premium 解锁:  ${CYAN}ℹ lite 模式未接管 YouTube 影音，保持原生直连以避免视频流 403${NC}"
    elif [ -z "$YT_RES" ] || [ "${YT_CODE:-000}" = "000" ]; then
        echo -e "YouTube Premium 解锁:  ${RED}✗ 请求超时或连接失败 (HTTP ${YT_CODE:-000})${NC}"
        CRITICAL_FAIL=1
    elif echo "$YT_RES" | grep -q "www.google.cn" || [ "$YT_REG" = "CN" ]; then
        echo -e "YouTube Premium 解锁:  ${RED}✗ 仍显示送中 [CN] (请检查分流与 DNS 接管)${NC}"
        CRITICAL_FAIL=1
    elif is_restricted_country_code "$YT_REG"; then
        echo -e "YouTube Premium 解锁:  ${YELLOW}⚠ 归属受限区 [${YT_REG}] (建议选菜单 5 刷新)${NC}"
    elif [ -n "$YT_REG" ]; then
        echo -e "YouTube Premium 解锁:  ${GREEN}✓ 脱离送中 (真实归属: [${YT_REG}])${NC}"
    else
        echo -e "YouTube Premium 解锁:  ${YELLOW}⚠ HTTP ${YT_CODE} 但未提取到 contentRegion 字段${NC}"
    fi

    if [ "${GOOGLE_CODE:-000}" = "000" ] || [ -z "$GOOGLE_BODY" ]; then
        echo -e "Google 搜索/API 解锁:  ${RED}✗ 请求超时或连接失败 (HTTP ${GOOGLE_CODE:-000})${NC}"
        CRITICAL_FAIL=1
    elif [ "$GOOGLE_GEO" = "CHN" ] || echo "$GOOGLE_BODY" | grep -qiE '"gl":"cn"'; then
        echo -e "Google 搜索/API 解锁:  ${RED}✗ 仍处于送中状态 (定位: ${GOOGLE_GEO:-CN})${NC}"
        CRITICAL_FAIL=1
    elif [[ "$GOOGLE_CODE" =~ ^(200|302)$ ]]; then
        echo -e "Google 搜索/API 解锁:  ${GREEN}✓ 正常连通 (HTTP ${GOOGLE_CODE}, 定位: ${GOOGLE_GEO:-未知})${NC}"
    else
        echo -e "Google 搜索/API 解锁:  ${YELLOW}⚠ 异常状态码: HTTP ${GOOGLE_CODE}${NC}"
    fi

    if [ "$GEMINI_OK" -eq 1 ]; then
        echo -e "Google Gemini AI:      ${GREEN}✓ 正常可用 (HTTP ${GEMINI_CODE}, 地区已解锁)${NC}"
    elif [ "${GEMINI_CODE:-000}" = "000" ] || [ -z "$GEMINI_BODY" ]; then
        echo -e "Google Gemini AI:      ${RED}✗ 请求超时或无响应 (HTTP ${GEMINI_CODE:-000})${NC}"
    else
        echo -e "Google Gemini AI:      ${RED}✗ 当前出口地区不支持或被拒 (HTTP ${GEMINI_CODE})${NC}"
    fi

    if [ "$UNLOCK_MODE" = "google" ]; then
        echo -e "OpenAI / ChatGPT:      ${CYAN}ℹ google 纯谷歌模式未接管 ChatGPT，保持原生直连${NC}"
    elif [[ "$CHATGPT_CODE" =~ ^(200|301|302|307|308)$ ]]; then
        echo -e "OpenAI / ChatGPT:      ${GREEN}✓ 正常连通 (HTTP ${CHATGPT_CODE})${NC}"
    elif [ "$CHATGPT_CODE" = "403" ]; then
        echo -e "OpenAI / ChatGPT:      ${YELLOW}⚠ 触发 Cloudflare WAF/IP 风控 (HTTP 403，建议菜单 5 换新 IP)${NC}"
    else
        echo -e "OpenAI / ChatGPT:      ${RED}✗ 不可达或异常 (HTTP ${CHATGPT_CODE:-000})${NC}"
    fi

    echo -e "IPv6 防泄漏状态:       ${CYAN}${IPV6_STATUS}${NC}"
    echo -e "分流模式 / 防火墙命中: ${CYAN}${UNLOCK_MODE}${NC} / ${CYAN}${MANGLE_PKTS:-0} pkts${NC}"
    echo "========================================================"
    return "$CRITICAL_FAIL"
}

# ---------------------------------------------------------
# 导出代理核心原生 WireGuard 出站配置 (sing-box / Xray)
# ---------------------------------------------------------
export_proxy_config() {
    if [ ! -f /etc/wireguard/warp0.conf ]; then
        echo -e "${RED}[错误] 尚未生成 /etc/wireguard/warp0.conf，请先运行安装或注册。${NC}"
        return 1
    fi

    local PRIV V4 V6 PUB EP HOST PORT
    PRIV=$(sed -n 's/^[[:space:]]*PrivateKey[[:space:]]*=[[:space:]]*//p' /etc/wireguard/warp0.conf | head -n 1)
    V4=$(sed -n 's/^[[:space:]]*Address[[:space:]]*=[[:space:]]*//p' /etc/wireguard/warp0.conf | head -n 1 | cut -d',' -f1 | tr -d ' ')
    V6=$(sed -n 's/^[[:space:]]*Address[[:space:]]*=[[:space:]]*//p' /etc/wireguard/warp0.conf | head -n 1 | cut -d',' -f2 | tr -d ' ')
    PUB=$(sed -n 's/^[[:space:]]*PublicKey[[:space:]]*=[[:space:]]*//p' /etc/wireguard/warp0.conf | head -n 1)
    EP=$(sed -n 's/^[[:space:]]*Endpoint[[:space:]]*=[[:space:]]*//p' /etc/wireguard/warp0.conf | head -n 1)
    HOST="${EP%:*}"
    HOST="${HOST#[}"
    HOST="${HOST%]}"
    PORT="${EP##*:}"

    if [ -z "$PRIV" ] || [ -z "$V4" ] || [ -z "$V6" ] || [ -z "$PUB" ] || [ -z "$HOST" ] || [[ ! "$PORT" =~ ^[0-9]+$ ]]; then
        echo -e "${RED}[错误] /etc/wireguard/warp0.conf 配置字段不完整，无法导出有效的 JSON！${NC}" >&2
        return 1
    fi

    # 若 warp-account.conf 中保存了 client_id，则解码为 3 字节 reserved 字段以防风控丢包
    local RESERVED_JSON="" RESERVED_LINE_SB="" RESERVED_LINE_XR=""
    if [ -f /etc/wireguard/warp-account.conf ]; then
        local CID BYTES
        CID=$(awk -F= '/^CLIENT_ID=/{print $2}' /etc/wireguard/warp-account.conf 2>/dev/null)
        if [ -n "$CID" ]; then
            BYTES=$(printf '%s' "$CID" | base64 -d 2>/dev/null | od -An -v -tu1 2>/dev/null | tr -s ' \n' ',' | sed 's/^,//; s/,$//; s/,/, /g')
            if [ -z "$BYTES" ] && command -v python3 &>/dev/null; then
                BYTES=$(python3 -c "import base64,sys; print(', '.join(str(b) for b in base64.b64decode(sys.argv[1])))" "$CID" 2>/dev/null)
            fi
            [ -n "$BYTES" ] && RESERVED_JSON="[${BYTES}]"
        fi
    fi
    if [ -n "$RESERVED_JSON" ]; then
        RESERVED_LINE_SB=$(printf ',\n  "reserved": %s' "$RESERVED_JSON")
        RESERVED_LINE_XR=$(printf ',\n    "reserved": %s' "$RESERVED_JSON")
    fi

    echo -e "\n${CYAN}=== sing-box (1.10+) WireGuard Outbound 片段 ===${NC}"
    cat << EOF
{
  "type": "wireguard",
  "tag": "warp-out",
  "server": "${HOST}",
  "server_port": ${PORT},
  "local_address": ["${V4}", "${V6}"],
  "private_key": "${PRIV}",
  "peer_public_key": "${PUB}",
  "mtu": 1280${RESERVED_LINE_SB}
}
EOF

    echo -e "\n${CYAN}=== Xray-core WireGuard Outbound 片段 ===${NC}"
    cat << EOF
{
  "protocol": "wireguard",
  "tag": "warp-out",
  "settings": {
    "secretKey": "${PRIV}",
    "address": ["${V4}", "${V6}"],
    "mtu": 1280,
    "peers": [
      {
        "publicKey": "${PUB}",
        "endpoint": "${EP}",
        "allowedIPs": ["0.0.0.0/0", "::/0"],
        "keepAlive": 10
      }
    ]${RESERVED_LINE_XR}
  }
}
EOF
    echo ""
}

# ---------------------------------------------------------
# 安装执行器与智能主流程
# ---------------------------------------------------------
run_full_install() {
    backup_system_state
    auto_clean_old_warp 0
    install_dependencies || return 1
    setup_warp_profile || return 1
    setup_dnsmasq_rules || return 1
    setup_routing_rules || return 1
    ensure_clean_warp_region || true
    test_unlock_status
}

smart_install_flow() {
    # 若旧版 WARP 正在运行，先临时停用运行时分流以免原生探测走入旧 WARP
    local HAD_EXISTING_WARP=0
    if ip link show "$WARP_IFACE" &>/dev/null || [ -f /etc/dnsmasq.d/warp_unlock.conf ]; then
        HAD_EXISTING_WARP=1
        echo -e "${YELLOW}[提示] 检测到已有 WARP 分流配置，先停用分流以精准探测原生出口...${NC}"
        backup_system_state
        auto_clean_old_warp 0
    fi

    check_native_songzhong
    local probe_rc=$?
    if [ $probe_rc -eq 0 ]; then
        echo -e "\n${YELLOW}>>> 检测到原生出口送中或处于 AI 受限区，开始全自动部署 WARP 动态分流...${NC}"
        run_full_install
    else
        echo -e "\n${GREEN}======================================================${NC}"
        echo -e "${GREEN}提示：原生 IP 基础定位正常（或探测暂时无法直连）。${NC}"
        echo -e "${YELLOW}若您仍希望为 Google/YouTube/AI 服务启用 WARP 隔离保护，可继续安装。${NC}"
        echo -e "${GREEN}======================================================${NC}"
        read -p "是否继续安装 WARP 动态分流？[Y/n] (默认按回车继续): " force_choice
        force_choice=${force_choice:-y}
        case "$force_choice" in
            [yY][eE][sS]|[yY])
                run_full_install
                ;;
            *)
                if [ $HAD_EXISTING_WARP -eq 1 ]; then
                    restore_dns_and_services 1
                    echo -e "\n已取消重装，原 WARP 分流已卸载并恢复原生网络与 DNS。\n"
                else
                    echo -e "\n已取消安装，系统原生网络与 DNS 未被改动。\n"
                fi
                ;;
        esac
    fi
}

with_warp_lock() {
    local LOCK_FILE="/run/warp-unlock.lock"
    [ -w /run ] || LOCK_FILE="/tmp/warp-unlock.lock"
    if command -v flock &>/dev/null; then
        exec 8>"$LOCK_FILE"
        if ! flock -n 8; then
            exec 8>&-
            echo -e "${RED}[错误] 检测到另一个 WARP 管理或守护任务正在执行，请稍后再试！${NC}" >&2
            return 1
        fi
    fi
    "$@"
    local rc=$?
    exec 8>&- 2>/dev/null || true
    return $rc
}

refresh_and_ensure_region() {
    refresh_warp_ip || return $?
    ensure_clean_warp_region || true
    return 0
}

print_usage() {
    cat << 'EOF'
用法: warp-google.sh [选项]
无参数运行时进入交互式管理菜单。

选项:
  -i, --install         智能检测送中并安装
  -f, --force           强制全新安装 / 修复 WARP 分流
  -m, --mode <MODE>     设置分流模式:
                          full   (默认，谷歌全家桶 + YouTube + AI)
                          google (仅谷歌全家桶 + YouTube + Google AI，非谷歌直连)
                          lite   (谷歌搜索/AI + OpenAI/Claude，不含 YouTube)
  -c, --check           检测原生归属与当前 WARP 解锁状态
  -r, --refresh         原子化刷新 WARP 出口 IP（自动规避受限区）
  -e, --export-proxy    导出 sing-box / Xray 原生 WireGuard 出站 JSON
  -u, --uninstall       彻底卸载并恢复原生网络与 DNS
  -h, --help            显示此帮助信息
EOF
}

# ---------------------------------------------------------
# CLI 参数解析与入口 (仅在直接执行时运行主流程，便于测试 source)
# ---------------------------------------------------------
main() {
    local ACTION=""
    while [ $# -gt 0 ]; do
        case "$1" in
            -i|--install) ACTION="smart_install"; shift ;;
            -f|--force) ACTION="force_install"; shift ;;
            -c|--check) ACTION="check"; shift ;;
            -r|--refresh) ACTION="refresh"; shift ;;
            -u|--uninstall) ACTION="uninstall"; shift ;;
            -e|--export-proxy) ACTION="export_proxy"; shift ;;
            -m|--mode)
                if [ -z "${2:-}" ] || { [ "$2" != "full" ] && [ "$2" != "google" ] && [ "$2" != "lite" ]; }; then
                    echo -e "${RED}[错误] --mode 参数仅支持 full、google 或 lite！${NC}" >&2
                    exit 1
                fi
                UNLOCK_MODE="$2"
                shift 2
                ;;
            -h|--help)
                print_usage
                exit 0
                ;;
            *)
                echo -e "${RED}[错误] 未知参数: $1${NC}" >&2
                print_usage
                exit 1
                ;;
        esac
    done

    require_root

    case "$ACTION" in
        smart_install)
            with_warp_lock smart_install_flow
            exit $?
            ;;
        force_install)
            with_warp_lock run_full_install
            exit $?
            ;;
        check)
            check_native_songzhong || true
            test_unlock_status
            exit $?
            ;;
        refresh)
            with_warp_lock refresh_and_ensure_region || exit $?
            test_unlock_status
            exit $?
            ;;
        uninstall)
            with_warp_lock auto_clean_old_warp 1
            echo -e "${GREEN}✓ 已彻底卸载并恢复原生网络与 DNS 配置。${NC}"
            exit 0
            ;;
        export_proxy)
            export_proxy_config
            exit $?
            ;;
    esac

    clear 2>/dev/null || true
    echo -e "${CYAN}"
    echo "╔════════════════════════════════════════════════════════════╗"
    echo "║     VPS 系统级 WARP 智能动态解锁脚本 (安全加固双栈版)     ║"
    echo "║   • 回环隔离：Dnsmasq 仅监听 127.0.0.1，杜绝开放解析漏洞   ║"
    echo "║   • 合规双栈：MTU=1280 + 独立路由表 51888 + 活体防泄漏     ║"
    echo "║   • 原子换新：先验新凭证再删旧设备，3 分钟守护自愈巡检     ║"
    echo "║   • 三档分流：full 全量 / google 纯谷歌 / lite 轻量模式    ║"
    echo "╚════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"

    echo "1. 智能运行 (精准检测双栈送中 + 自动安装)"
    echo "2. 强制安装 / 修复 WARP 动态解锁 (full 全量模式)"
    echo "3. 测试当前解锁与归属状态"
    echo "4. 彻底卸载恢复原生网络与 DNS"
    echo "5. 智能刷新 WARP 出口 IP (原子换新，规避 CN/RU/HK 等受限区)"
    echo "6. 强制安装轻量模式 (lite 搜索与 AI，不含 YouTube)"
    echo "7. 强制安装纯谷歌模式 (google 仅接管谷歌全家桶+YouTube+Google AI)"
    echo "8. 导出 sing-box / Xray 原生 WireGuard 出站配置"
    echo "0. 退出"
    echo ""
    read -p "请输入选项 [0-8] (默认按回车直接智能运行 [1]): " choice
    choice=${choice:-1}

    case "$choice" in
        1)
            with_warp_lock smart_install_flow
            ;;
        2)
            UNLOCK_MODE="full"
            with_warp_lock run_full_install
            ;;
        3)
            check_native_songzhong || true
            test_unlock_status
            ;;
        4)
            with_warp_lock auto_clean_old_warp 1
            echo -e "${GREEN}✓ 已彻底卸载并恢复原生网络与 DNS 配置。${NC}"
            ;;
        5)
            with_warp_lock refresh_and_ensure_region || true
            test_unlock_status
            ;;
        6)
            UNLOCK_MODE="lite"
            with_warp_lock run_full_install
            ;;
        7)
            UNLOCK_MODE="google"
            with_warp_lock run_full_install
            ;;
        8)
            export_proxy_config
            ;;
        *)
            exit 0
            ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
