# 配置说明

`.env` 只配置服务与网络，`config/users.txt` 只管理账号。两者修改后重启容器生效。
本版只支持此处列出的配置，不保留旧参数别名、环境变量账号或账号迁移逻辑。

## .env 规则

- 使用 `KEY=VALUE`；空行和 # 开头的注释会忽略，一个配置项只能出现一次。
- 支持 UTF-8（含 BOM）及 Windows CRLF，不支持多行值。
- 单/双引号内保留空格、冒号和 #；可转义外层引号与反斜杠，其他反斜杠序列按字面保留。
- 不执行 Shell 命令，不展开 `${变量}`。这与 Compose 自身的 .env 插值机制不同。
- 不认识的 VPN/NAT/PROXYARP/USER 配置会报错，避免拼写错误被静默忽略。
- 其他变量如 COMPOSE_PROJECT_NAME 可以由 Compose 使用，不导入 VPN 进程。
- 每次启动从文件重新读取；删除或注释配置会恢复默认，不保留容器创建时的旧值。

| 参数 | 作用 | 未填写/留空时 |
|---|---|---|
| `VPN_DOMAIN` | 连接域名及服务器身份 | 必填 |
| `VPN_MODE` | `nat` / `proxyarp` | `nat` |
| `VPN_CERT_FILE` | ssl/ 内的 fullchain 文件名 | `server.crt` |
| `VPN_KEY_FILE` | ssl/ 内的私钥文件名 | `server.key` |
| `VPN_DNS` | 逗号分隔的 IPv4 DNS 地址 | NAT：1.1.1.1,8.8.8.8；Proxy ARP：池所在 /24 的 .1 和 1.1.1.1 |
| `VPN_ROUTES` | VPN 路由范围，逗号分隔的 IPv4 目标 CIDR | 两种模式均为 0.0.0.0/0 |
| `NAT_POOL` | NAT 客户端地址池 | 10.66.0.0/24 |
| `PROXYARP_POOL` | 同 LAN 的客户端地址池 | 192.168.0.201-192.168.0.210 |
| `PROXYARP_LAN` | 局域网网段 | 根据池推导 /24 |
| `PROXYARP_GATEWAY` | 非 LAN VPN 流量的下一跳 | 使用宿主机原有路由 |

DNS 和路由列表不能含空格或空列表项，目前只支持 IPv4。
网关不会自动改变 DNS 或自动启用全隧道。实际 LAN 不是 /24 或 DNS 不在 .1 时应手动填写。

## 账号与密码

普通模式下，从 `config/users.example` 复制出 `config/users.txt`，每行一个 VPN 用户。管理模式下，该文件只填写一组 Web 管理员凭据，VPN 用户在后台创建。

```text
alice:你的密码
bob:可包含冒号:以及 # 空格和引号
```

- 用户名仅限英文字母、数字、下划线、点、@ 和连字符，不得重复。
- 第一个冒号后的全部内容都是密码，不做变量替换、去空格或引号解析；不要额外包引号。
- 密码不能为空或含回车/换行。文件支持 UTF-8 和 CRLF。
- 空行和 # 开头的注释忽略；通过注释整行禁用账号。
- 只需填写 `用户名:密码`，不填写密码类型；`{NT}` 是程序保存哈希的保留前缀，不用于明文密码。

容器启动时把明文密码转换成 NT 哈希，原子替换文件内容：

```text
alice:{NT}32位十六进制NT哈希
```

已有 `{NT}` 哈希不会重复计算。密码重置时将该行改回 `alice:新密码`，然后重启容器。
客户端始终输入原始密码。删除或禁用账号后需要重启，现有 VPN 连接会随重启断开。

EAP-MSCHAPv2 需要 NT 哈希 `MD4(UTF-16LE(password))`，因此不能直接改用 bcrypt/Argon2 等哈希。
strongSwan 使用 `ntlm` 类型凭据及 `secret = 0x...` 加载 NT 哈希，运行配置不保存明文密码。
这不是可逆加密，哈希本身仍是敏感凭据，账号文件、锁及临时文件权限均为 600。

启动使用同目录锁文件（最长等待 10 秒），完成全文件校验后才写回；转换失败或检测到编辑变动时不覆盖原文件。
写回采用同目录临时文件和原子重命名，不生成明文备份；config/ 必须可写且使用目录挂载。
不要同时启动多个服务实例共享同一份账号文件。编辑器若恰好在最终检查与替换之间保存，仍可能产生竞争，应在修改完成后再重启。
实际 users.txt、锁、临时文件和账号备份由 Git 及 Docker 构建上下文忽略。

## 加密算法与客户端兼容

算法策略统一放在 `scripts/lib/strongswan.sh`，不增加需要日常维护的 `.env` 参数。

- IKE 握手优先 AES-128-CBC / SHA-256 / MODP2048，另外提供 AES-128-GCM / PRF-SHA-256 和 ECP256 组合。
- ESP 数据传输按 AES-128-CBC / SHA-256、AES-128-GCM、AES-256-CBC / SHA-256、AES-256-GCM 的顺序协商。
- SHA-1、MODP1024 和 3DES 仅作为兼容回退保留，不代表推荐的安全水平。
- Windows 默认 IKE 提案使用 MODP1024，ESP 提案还包含 DES 和 NULL。服务器保留回退意味着 Windows 可能连上但协商到旧算法；Windows 客户端应按 [官方互操作步骤](windows-client.md) 设置 MODP2048 和强 ESP 加密，或使用文档中的 PowerShell 策略精确匹配服务器首选算法。
- GCM 使用 128 位认证标签，不叠加单独的 SHA 完整性算法。ESP 不额外增加 DH 组；Windows 客户端精确匹配时将 PFS 设为 None，服务器由客户端发起 CHILD_SA 重协商。

J1900 不支持 AES-NI，AES-128-CBC / SHA-256 是兼顾兼容性的保守首选；此排序未经该宿主机吞吐测试，不能保证 CBC 比 GCM 更快。
只协商并使用一个组合，不会同时执行列表中的全部算法。支持双方哪些组合、宿主机内核的算法支持决定最终结果。

运行后可查看实际协商结果：

```bash
docker exec ikev2-mschapv2 swanctl --list-sas
```

查看连接的 IKE 和 CHILD_SA 算法；实际业务吞吐主要取决于 CHILD_SA 的 ESP 算法。
这是程序内置策略变更，部署时需要更新镜像并重新创建容器；仅重启旧镜像不会获得新算法配置。

依据：[strongSwan 算法提案与选择顺序](https://docs.strongswan.org/docs/latest/config/proposals.html)、[Windows 默认提案及重协商兼容说明](https://docs.strongswan.org/docs/latest/interop/windowsClients.html)、[Intel J1900 规格](https://www.intel.cn/content/www/cn/zh/products/sku/78867/intel-celeron-processor-j1900-2m-cache-up-to-2-42-ghz/specifications.html)。

## Proxy ARP 与旁路由

池必须完全属于 LAN，避开 DHCP、现有设备、宿主机和 LAN 网络地址/广播地址。
192.168.0.0/24 LAN 可以使用 192.168.0.201-192.168.0.210 或 192.168.0.240/29，不要包含 .255。
网关必须直接可达、在 LAN 内且不在池内，不能是宿主机自身。旁路由需支持转发及上网 NAT/回程。

模块精确匹配客户端源地址池，在优先级 218 使用 `table main suppress_prefixlength 0`（协议标记 186）保留宿主机直连及 Docker 网桥路由并抑制 `0.0.0.0/0`，再在优先级 219 将非直连公网流量导入表 20162（协议标记 186），先于 strongSwan 默认的 220 规则；本机交付仍优先。
配置 `PROXYARP_GATEWAY` 后，启动前会先通过当前直连出口探测网关连通性（ICMP 或 ARP 邻居状态 `REACHABLE`/`DELAY`/`PERMANENT`），最多等待 180 秒（可用 `IKEV2_GATEWAY_WAIT_SECONDS` 覆盖，设 `0` 跳过），以兼容同机 `macvlan` 旁路由及宿主机互通网卡晚于容器就绪的开机时序；超时后打印警告并继续启动，避免旁路由故障阻断局域网回连。
若 `PROXYARP_GATEWAY` 与宿主机当前生效的默认网关（`ip -4 route get 1.1.1.1`）一致，则跳过创建表 20162 与 218/219 规则，仅保留 `send_redirects=0` 设置。
检测到外部规则占用 218/219 优先级或 20162 表时拒绝启动，不修改宿主机默认路由或 strongSwan 的 220 表。
注意：`suppress_prefixlength 0` 仅抑制 `/0` 默认路由；若宿主机同时运行向 `main` 表写入 `0.0.0.0/1` 与 `128.0.0.0/1` 的 TUN 代理，VPN 公网流量仍会命中主表的 `/1` 路由。
正常退出及下次启动时清理本模块规则；强制终止后的残留会在下次启动清理。
网关功能关闭宿主机 all 及网关网卡的 send_redirects，停止后保留该设置。
farp 代答在线客户端的 ARP，使 LAN 回包交给 VPN 服务器。

```bash
ip -4 rule show
ip -4 route show table 20162
ip -4 route show table 220
```

自定义宿主机策略路由时需检查更高优先级规则。远程网络与家里网段重叠仍可能冲突。
同网段虚拟地址不等同二层桥接，广播、组播及设备自动发现不保证可用。

## 防火墙与服务生命周期

项目使用 `IKEV2_INPUT`、`IKEV2_FORWARD`、`IKEV2_POSTROUTING`、`IKEV2_MANGLE_FORWARD` 专属链，及带 `ikev2-managed-v1` 标记的跳转规则。
UDP 500/4500 用于握手与 NAT-T；访问宿主机或转发业务流量的放行同时匹配 VPN 地址池和 IPsec 策略，避免仅凭源地址放行，并在 `mangle FORWARD` 对 IPsec 流量执行 `TCPMSS --clamp-mss-to-pmtu` 以避免低 MTU 网络（如蜂窝移动网络）大包卡死。
正常停止会清理自有规则，下次启动会回收异常退出留下的自有规则，再按新模式和地址池重新建立。
同名链被其他服务占用或被外部规则引用时会报错，不清空外部链。历史版本留下的无标记规则不会自动删除；升级时需自行确认旧规则，尤其是旧地址池的 MASQUERADE，不要清空整个宿主机防火墙。

启动前校验配置、账号、证书身份/有效期与密钥匹配；VICI 就绪且连接、凭据加载成功后才标记服务就绪。
健康检查检测就绪标记和 VICI 响应，不检测真实客户端或互联网连通性；`unhealthy` 状态本身不会触发 Docker 自动重启，进程退出由重启策略处理。
停止宽限期为 30 秒，供 strongSwan 关闭和规则清理。IPv4 转发及网关网卡的 ICMP redirect 设置属于宿主机全局状态，停止后保留，不擅自恢复其他服务可能正在使用的值。
同一宿主机仅运行一个项目实例，不与其他 VPN 实例共享账号目录、专属链和路由表。

依据：[strongSwan NTLM 凭据](https://docs.strongswan.org/docs/5.9/swanctl/swanctlConf.html#_secrets_ntlmsuffix)、[转发与分流](https://docs.strongswan.org/docs/5.9/howtos/forwarding.html)、[farp](https://docs.strongswan.org/docs/5.9/plugins/farp.html)。

## 共享公网出口与连接诊断

管理模式下，登录后台打开「连接诊断」。拨号前后各刷新一次，比较同一时间段的增量。统计范围为宿主机 IPv4 本地输入和输出，规则位于常规 filter 链之前。其他客户端、重传和无效包也会计数。UDP 4500 的 IKE 子计数要求 UDP 载荷至少 32 字节并以四个零字节开头，只检查标记，不验证握手有效性。

| 现象 | 下一步 |
| --- | --- |
| UDP 500 接收无增量 | 在宿主机用 `tcpdump -ni any 'udp port 500 or udp port 4500'` 复核，再查客户端出口和公网转发 |
| 接收增加，握手日志为空 | 核查日志连接状态、宿主机过滤规则、监听进程及报文有效性 |
| 初始响应已生成，UDP 500 发送增加，未见认证请求 | 对照客户端抓包检查回程和 UDP 4500 |
| 反复出现同 IP 半连接达到上限 | 确认来自正常重拨后，尝试提高阈值并比较相同网络下的成功率 |
| 进入认证后失败 | 按 IKE 编号对照证书、账号和并发策略日志 |

事件通过独立 VICI 连接按 strongSwan 日志文本分类，升级后措辞变化或高负载可能导致漏记。只在内存保留最近 50 条的 UTC 时间、阶段和可用的 IKE 编号。累计次数包含重传。诊断表 `ip ikev2_diagnostics` 由本项目独占，容器重启会清零。采集失败不阻止 VPN 启动。

两种账号模式都可在 Compose 的 `.env` 设置 `IKEV2_BLOCK_THRESHOLD=12`，范围 5 到 30，默认 5。更新镜像和 Compose 文件后执行 `docker compose up -d --force-recreate`，现有连接会中断。单纯重启无法更新容器环境变量。恢复默认值同样需要重建。提高阈值会增加单一来源可占用的握手资源，不改变 Cookie 保护、账号并发上限或 30 秒半连接超时。

在 Linux 仓库根目录执行 `sudo bash tests/diagnostics.sh` 可验证双层 NAT 下的 UDP 重发和计数。需要 nftables、iptables、iproute2、ping、Python 3 和网络命名空间支持。该测试使用模拟报文，不执行客户端认证。

### 运行状态与协议计数

诊断页刷新时，管理进程通过独立的 VICI 连接只读查询 `stats` 和 `get-counters`。工作线程、四级队列和半连接是瞬时值。协议统计来自 counters 插件的全局计数，自 charon 启动或上次重置起累积。插件不可用时仍可查看网络层和日志。对照 `swanctl --stats` 和 `swanctl --counters` 可以复核。

观察多个时点，持续没有空闲线程且队列增长时再分析负载。EAP 会多轮交互，协议消息数量不能当作登录人数。换钥计数仅作观察，是否仍能通信需要隧道内业务探测。

### 发布前的真实 IKEv2 测试

在支持 XFRM、网络命名空间、nftables 和 netem 的隔离 Linux 测试机运行。以下命令使用特权测试容器，不挂载生产凭据或宿主机网络。

```bash
docker build -t ikev2:verify .
docker build -f tests/network.Dockerfile -t ikev2:network-test .
docker run --rm --privileged --network none ikev2:network-test
docker run --rm --privileged --network none -e IKE_TEST_MTUS=1280 -e IKE_ACCELERATE=yes -e IKE_SOAK_SECONDS=48 ikev2:network-test
docker run --rm --privileged --network none -e IKE_TEST_MTUS=1400 -e IKE_SOAK_SECONDS=86400 ikev2:network-test
```

测试使用项目的文件模式配置生成器、临时证书和两个独立 charon 进程。双层 NAT 链路在客户端出口注入 50±10 毫秒延迟，依次测试 MTU 1500、1492、1400、1280、1200，最后一档丢弃首个 UDP 500 请求。每档验证 EAP-MSCHAPv2、虚拟地址、UDP 封装、隧道内 900 字节 ICMP 和客户端发起的两类换钥。延长测试每 10 秒探测一次，持续时间按每档计算。加速模式只缩短测试客户端的定时器，单独运行一档。24 小时测试按需运行，不计入常规发布检查。该环境不能替代原生客户端、真实移动网络或大流量压力测试。
