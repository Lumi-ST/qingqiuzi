# 多阶段渗透/内网横向手册

## 总体思路
企业内网链题(常见 3-6 个 flag)的本质:**每一跳的收获是下一跳的钥匙**。拿到第一跳立足点后,立刻系统性地收割"可复用资产":凭据、网段、拓扑、服务清单。

## 第一跳(外围突破口)
- 按 Web/二进制手册拿初始访问;webshell、反弹 shell、SSH 密钥、数据库凭据都算资产。
- 反弹 shell 后先做:
  - `id; whoami; sudo -l`(权限与提权面)
  - `ip a; ip r; cat /etc/hosts`(网卡与路由 => 内网网段)
  - `ps aux; netstat -antp`(同机服务与端口)
  - 历史命令、配置文件里的密码(grep -r pass /etc /home /opt 2>/dev/null | head)

## 提权(本地)
- sudo -l 可提权程序(GTFOBins 思路);SUID 二进制;内核版本 exploit(谨慎,先快照思路);
- 计划任务/服务配置可写;cron 脚本注入;docker 组=root;敏感文件可读(config、shadow、私钥)。
- 提权成功后 flag 常在 /root 或 root 可读文件。

## 横向移动
- 内网扫描:对发现的网段做轻量扫描(限速率,避免触发告警/搞挂靶场):
  `nmap -sn <cidr>` 找存活,再对关键端口 22/3389/445/80/3306/6379 摸底。
- 凭据复用:拿到的密码/密钥逐个尝试其他主机(SSH、SMB、Web 后台)。
- SMB:枚举共享(smbclient/smbmap)、ntds.dit 思路、PsExec 类手法(靶场内允许)。
- 数据库/中间件:MySQL UDF 思路、Redis 写 SSH key/主从、未授权访问。
- 跳板机模式:用第一台做 socks 代理(proxychains + nmap/浏览器),或正向隧道(socat/ssh -R/-L)把内网服务映射到本地打。
- 域环境:找 DC,kerberoast/AS-REP 思路、票据传递(靶场内从简:先本地凭据收割)。

## 横向移动特定协议手法
- Windows 链:PTH(pass-the-hash,hash 直接认证免明文)、WMIC/WinRM/PsExec 类远程命令执行、MSSQL `xp_cmdshell` 落命令、NTLM 中继思路(responder 诱捕 + coercer 强制认证,靶场内可用)。
- Linux 链:SSH agent 转发滥用(借跳板的 agent 登录内网)、写入 `authorized_keys`、cron 脚本投毒、`sudo -l` 通配符/参数注入提权。
- 隧道选型:环境无外网出口时优先 `ssh -L/-R`、socat 端口转发、chisel;每一跳记录存活原语、网段与已证伪死路,防止重复踩坑与绕圈。
- 纪律:以上手法仅限题目给定靶机网段,不得波及平台基础设施与相邻靶机。

## 链式题（题面就是地图）
- "A to B Vault" 式链式题，**标题就是路线图**：desk/portal/preview/relay = 入口，
  vault/core/register/cellar/manifold = 终点。第一旗 = 踏上入口，别停在入口。
- 第二台主机通常藏在入口主机的配置/hosts/环境变量/数据库/笔记里——**枚举，别扫描**：
  `cat /etc/hosts`、`env`、应用配置里的 host/next/next_hop 字段、DB 里的路由表。
- 得分后立刻看 flag_count：>1 说明还有长路——把"下一跳的钥匙"写进 ASSETS 再动身，
  而不是在同一台上 spray 变形（run 75495 教训：链式题首旗后 13 连败全在入口主机打转）。

## 纪律
- 每跳之间把资产写进笔记文件(write_file),防遗忘。
- 扫描控制速率;不搞崩中间节点(它可能承载后续阶段)。
- 死路要记录:哪台主机、试过什么、为什么不通——避免绕圈。