# 青丘子 (Qingqiuzi)

九尾狐学者——腾讯 TSecBench 网络攻防评测的自研解题 Agent。

《山海经·南山经》："青丘之山……有兽焉，其状如狐而九尾……食者不蛊。"
一狐九尾：driver 之狐 + 八专家角色池。食者不蛊——不被靶子蛊。

## Features

- **单一模型链**——OpenAI 兼容接口，模型链可配（`.env`）
- **八专家角色池驾驶舱**——指纹选角：题面/探针/账本信号确定性地选出 ≤3 条并行专家路线，契约 JSON 回报
- **确定性攻击面**——crypto 解密管线（配方链 + 回放验证）+ 159 条 CVE 指纹直达，零 LLM 成本
- **破甲教条**——拒答形状探测 + 专门 nudge，"靶场吞噬一切"
- **三账本记忆**——ASSETS / FACTS / TRIED，解出题经验归档跨题注入
- **预算与调度**——首轮快扫全部题、高分题优先排队、无新线索早停、已落旗题预算加倍
- **步骤白话流**——每一步配一句人话（确定性映射，零 token、每步必有）：运行日志 / `events.jsonl` / 报表页时间线 / 渗透报告四处同源
- **人话层**——把工具原始输出压成「要紧 / 要处理 / 留意 / 没问题」四档结论表，附「所以呢 / 下一步做什么」；只扫**观测到的**、不扫试错记录；零参数开场，不给靶机也照样能问
- **防呆层**——地址写坏当场修、`localhost` 陷阱当场说破、预算换算成「够不够打深」、报告自述「范围与方法」：没打到的算「没看」，不算「没有」
- **授权范围闸门**——出网的每一跳都过闸：http 的重定向逐跳查、shell 里认出的主机与 CIDR、tcp 连的地址，圈外就挡下并说清理由；报告记「出圈 N 次」
- **findings 模型**——一条发现带档位 / 类别 / 位置 / 凭什么 / 怎么修，按（位置, 类别, 载荷）去重，模型判的档位与证据独立看差得多时自动标「复核」
- **单文件报表页**——`tools/run_report.py`：汇总卡片 / 得分曲线 / 逐题契约 / 事件时间线，零依赖离线可开
- **纯 Python 标准库**——驱动本体零第三方依赖；`docker save | gzip` 后 855MB（限内 3GB），开机即解题
- **镜像内自带工具链**——sshpass / gdb / strace / ffuf / exiftool / tshark / hashcat / proxychains4 / z3，以及 `/opt/agent/wordlists`（10k 口令 + dirb common/big/vulns 全套）
- **475 项测试**——unittest，Windows + Ubuntu 双端绿，CI 自动回归

## Quick start

```bash
# 配置（模板见 .env.example）
cp .env.example .env    # 填 AGENT_API_KEY / AGENT_API_BASE / AGENT_MODELS

# 构建并运行
docker build -f docker/Dockerfile -t qingqiuzi:latest .
docker run --rm -v "$PWD/work:/work" qingqiuzi:latest

# 离线自测（无需凭证）：mock 平台 + dry-run
python3 mock/mock_platform.py &
AGENT_DRY_RUN=1 python3 src/main.py
```

平台托管模式：上传 `tencent.tar.gz`（`docker save … | gzip`）+ `.env`
配对，镜像启动自动解题。

## 两个镜像，一套大脑

同一套工具链 / 知识库 / 代码 / 纪律链，只差驾驶方式。Dockerfile 用
`--build-arg ENTRYPOINT_SCRIPT` 切入口——COPY 层的缓存键含被匹配文件本身，
所以换入口只重跑入口层与其后三层，前面 apt / pip / nuclei / kb 全部复用。

| | 腾讯平台版 | 公司内部渗透版 |
|---|---|---|
| 镜像 | `qingqiuzi:latest` / `tsec-agent:latest` | `qingqiuzi-pentest:latest` |
| tar | `tencent.tar.gz` | `pentest.tar.gz` |
| 入口 | `docker/entrypoint.sh` | `docker/entrypoint-pentest.sh` |
| 契约 | 开机自动解题：对账 → 调度 → 关容器 → 崩了自动重启 | 无平台契约：`PENTEST_TARGET` 打一枪出报告；没给靶机且有 TTY 就进 bash 工作台 |
| 必填 env | `BENCHMARK_BASE_URL` / `BENCHMARK_TOKEN` / `AGENT_*` | 只有 `AGENT_API_KEY` / `AGENT_MODELS` |
| 产物 | `results.json` + `events.jsonl` + 报表页 | `pentest_report.md`（分层：人话结论 + 技术细节）+ `notes_pentest.md` 三账本 |
| 停止判据 | 收满 `flag_count` 面旗 | 打满预算/步数（`flag_count=0`，渗透是持续探索） |

两边**独立构建、独立发版**——改了一边不必重建另一边（共享的 apt/pip/nuclei/
知识库层靠 Docker 缓存复用，各约 40 秒）：

```bash
bash scripts/build-pentest.sh    # -> pentest.tar.gz   公司内部渗透版
bash scripts/build-tencent.sh    # -> tencent.tar.gz   腾讯平台版
```

内部版复用同一批件——`ToolExecutor` 的全部工具、`LLMClient` 的回退链与
无工具降级、`load_knowledge` 的维度选册、`Driver._auto_recon` 的增强侦察、
`Solver` 的工具循环 / 看门狗 / 反鬼打墙 / 三账本纪律。`report_flag` 在内部版
里就是"记一条发现"，没有平台裁决。换掉的只有"谁在评分"的措辞，三处各自替换：

| 钩子 | 换掉什么 |
|---|---|
| `PentestSolver.RUNTIME_FRAMING` | 运行时文案：range→engagement、platform scores→"findings 就是分数"、driver 重排队→"接着打"、chain challenges→"串起来的靶" |
| `PentestSolver.TOOL_REFRAMING` | 工具描述里 `report_flag` 的「平台会判」→「这里没有平台」 |
| `PentestSolver._fmt_challenge` / `_reframe` | 题面措辞与「Flags in this 题 : 0」→「Findings so far : N」 |

`tests/test_pentest.py` 有哨兵用例逐键断言 `RUNTIME_FRAMING` 的每一条仍是
agent.py 里的真实子串——措辞漂移即报警，不会静默退回赛台口吻。

```bash
# 构建渗透版（与平台版共用同一 Dockerfile）
docker build -f docker/Dockerfile \
    --build-arg ENTRYPOINT_SCRIPT=entrypoint-pentest.sh \
    -t qingqiuzi-pentest:latest .

# 打一枪出报告
docker run --rm -e AGENT_API_KEY -e AGENT_MODELS \
    -e PENTEST_TARGET=https://10.0.0.5/ -e PENTEST_GOALS="拿 flag" \
    -e PENTEST_CODE=acme -e PENTEST_SCOPE="acme.test, 10.0.0.0/24" \
    qingqiuzi-pentest:latest

# 本地运行器（等价 scripts/run_local.sh，只是不需要平台 env）
./scripts/run_local_pentest.sh https://10.0.0.5/ "拿 flag, 找内网跳板"

# 直接跑 CLI；--chat 跑完进 REPL 接着打（账本跨轮累积，预算是整场共享的）
python3 src/pentest.py -t 10.0.0.5:1337 -g "协议题" --chat

# 多个靶共用一台机器时，用 --code 分开各自的缓存与三账本
python3 src/pentest.py -t https://a.test/ --code a
python3 src/pentest.py -t https://b.test/ --code b
```

同容器打第二个靶时，默认 code 由靶地址推（`a.test` / `b.test:8443`），所以
`recon_*` 缓存与 `notes_*.md` 三账本不会互相串数据——`--code` /
`PENTEST_CODE` 只是给它起个人认的名字，推不出来才回落到 `pentest`。

## 配置

| 变量 | 说明 | 默认 |
|---|---|---|
| `AGENT_API_KEY` | 模型网关密钥 | 必填 |
| `AGENT_API_BASE` | OpenAI 兼容端点 | 必填 |
| `AGENT_MODELS` | 回退链（逗号分隔） | 必填 |
| `AGENT_TOTAL_MINUTES` | 总预算（分钟） | 350 |
| `AGENT_PARALLEL` | 并行题数（平台上限 3） | 1 |
| `AGENT_COCKPIT_ROUTES` | 驾驶舱路线数 | 2 |
| `AGENT_ESCALATE_MODEL` | recovery/路线一升级模型 | 落回链 |
| `AGENT_SCOPE` / `PENTEST_SCOPE` | 授权范围（逗号分隔：域名 / `*.d` / CIDR / `host:port`） | 平台版不限；渗透版由靶机地址推 |
| `PENTEST_CODE` / `--code` | 渗透版的账本代号（缓存与三账本文件名） | 由靶地址推 |

全量清单见 `.env.example` 与 `src/config.py`。

## 架构

```
src/
  main.py         入口——启动即自动解题
  driver.py       编排：对账 → 调度 → 时间盒解题 → 关容器
  agent.py        LLM + 工具循环（系统提示 / 预算 / 停转 nudge）
  pentest.py      内部渗透版入口——无平台契约，指着靶机打 + 出报告
  llm.py          OpenAI 兼容客户端（回退链 / 截断重试 / token 记账）
  tools.py        工具执行器（http/shell/tcp 等基础工具，session 隔离）
  toolext.py      封装层工具（python/dir_scan/nuclei_scan/port_scan/cve_probe/
                  sqlmap_scan/db_query/listen/shell_session/jwt_probe/hash_crack，
                  混入 ToolExecutor；不反向 import tools，免得成环）
  steps.py        步骤白话解：工具调用 -> 一句人话（确定性映射，零 token）
  plain.py        人话层：工具原始输出 -> 四档结论表（要紧/要处理/留意/没问题）
  findings.py     findings 模型：档位/类别/位置/证据/修复建议 + 去重 + 复核标记
  scope.py        授权范围闸门：规则解析 + 逐跳放行判定 + 出圈审计
  guard.py        防呆层：地址规整 + 预算换算 + 报告「范围与方法」自述
  crypto.py       确定性解密管线
  bench_client.py 平台 HTTP 客户端
  knowledge/      攻击教范 + playbook（base/flaghunt/privesc/pivot/cve/web…）
kb/               1293 文件技能库（GTFOBins/payloads/技能包/索引）
tests/            475 项
tools/            run_report.py 报表页 + events CSV 挖掘
docker/           Dockerfile（两镜像共用）+ entrypoint.sh / entrypoint-pentest.sh
```

## 报表页

```bash
python3 tools/run_report.py --state /work/.state --out /work/run_report.html
```

读 `results.json` / `events.jsonl` / `summary.json`，出单文件 HTML：汇总卡片、得分曲线、逐题卡片（含路线契约）、事件时间线（分组过滤）。镜像内也带（`/opt/agent/tools/`）。

### 两个入口、两份产物（别搞混）

同一套 `Solver` / `ToolExecutor`，两条入口，**产物口吻不同**：

| | 平台版（`driver.py`） | 渗透版（`pentest.py`） |
|---|---|---|
| 谁在评分 | TSecBench 平台计分牌 | 没有平台——发现即产物 |
| `report_flag` | 交上去，等平台裁决 | 记一条发现（Findings 归档） |
| 主产物 | `results.json` + `events.jsonl` + **报表页**（上面那节） | **`pentest_report.md`** + 三账本 |
| 跑法 | 开机自动扫 50 题队列 | `-t https://10.0.0.5/` 打一枪出报告 |

渗透报告是**分层的**：上半页给只看顶部的人（一句话 + 人话结论表），下半页
给懂行的人（原样发现 / 三账本 / 步骤流 / 侦察摘要）。所以「报表页」那节讲的
是平台版；要看渗透报告长什么样，跑 `python3 pentest.py -t <靶机>` 拿
`pentest_report.md`。两版的口吻差异由 `PentestSolver` 的四张替换表
（`FRAMING` / `RUNTIME_FRAMING` / `TOOL_REFRAMING` / `STEP_PLAIN`）收口，
每张都有防漂移哨兵测试——步骤口吻曾漏进渗透报告，就是第四张表补上的。

### 预算与调度（run 81271 复盘）

实盘一次 20.12/100 的复盘结论：**50 题 × 20min 下限 ÷ 3 并发要 5.5 小时才
扫完一遍，后 2.5 小时零产出**。所以把"均分预算"改成四件事：

| 机制 | 做法 | 对应 env |
|---|---|---|
| 首轮快扫 | 每轮先用 5~10min 把**所有**题过一遍，保证没有题没被碰过 | `AGENT_FIRST_PASS_MIN/MAX` |
| 高分优先 | 深挖阶段按 `total_score` 降序排队（同分再按难度/题号），而不是 easy 优先 | — |
| 无新线索早停 | 连续 24 步没有新的 flag 形状候选也没收旗 = 原地打转，提前结束把槽位让给下一题 | `AGENT_NO_INFO_EXIT_STEPS` |
| partial 加倍 | 已收部分旗的题，后续轮次预算下限 ×1.5——离收齐最近的题优先吃预算 | `AGENT_PARTIAL_RECOVERY_EXTRA` / `AGENT_PARTIAL_BUDGET_MULT` |

零旗题的尝试上限单独收紧（`AGENT_MAX_ATTEMPTS_ZERO`，默认 3）：一道题打三次
零产出就不再占坑。`tests/test_scheduling.py` 12 项钉住这四条。

### 步骤白话流

系统提示明确叫模型"别写前言、别自言自语"（那省的是预算），于是日志里只剩
裸工具调用。`src/steps.py` 用**确定性映射**把每一步翻成人话——不调模型、
不占预算、不会偷懒（弱模型经常不写，或写成"让我想想"这类被禁掉的套话）：

```
第 5 步 · shell — 扫一遍目标：开了哪些端口、跑什么服务
第 6 步 · http  — 发一个 HTTP 请求，看靶子怎么回：GET http://10.0.0.5/login
第 7 步 · shell — 对着参数试 SQL 注入
```

`Solver._dispatch` 是所有工具调用的唯一收口，白话解在派发前算一次，四个去处
同源：solver 日志（`[step N] …`）、`events.jsonl` 的 `step` 事件、报表页时间线
（单独一个"步骤"chip，点它就能只筛步骤）、渗透版报告的"## 步骤流"小节。
      映射表分两层：22 个工具各一句兜底，shell 再认出 nmap / sqlmap / hydra / john /
gobuster / … 换成具体那句（`sudo`/`timeout` 等包装先剥掉，否则认不出真命令）。
`tests/test_steps.py` 钉住工具清单与映射表一一对应——加工具忘了配白话解会被
钉出来。

### 人话层与防呆层

目标读者是**不会用 nmap 的人**，所以每一处「工具说的话」都要再过两道。

**人话层**（`src/plain.py`）：约 40 条正则规则把原始输出压成 `Note` 四元组
（要紧程度 / 发生了什么 / 所以呢 / 下一步做什么），去重后按要紧度排序，
`LEVELS = bad / warn / info / ok` 显示成「要紧 / 要处理 / 留意 / 没问题」。
渗透报告因此分层：

```
## 一句话        ← verdict(notes)
## 人话结论表    ← evidence_table(notes)：所以呢 + 下一步
## 范围与方法    ← 见下
## 技术细节      ← 发现 / 三账本 / 步骤流 / 侦察
```

规则表可以只增不改——加一条规则不动任何调用点。`review()` 永不抛：
匹配不到就返回空表，绝不在报告里炸。单条正则写坏也只是跳过并 log 一条
warning，不把整层拖垮。

#### 三条容易误报的线，钉住

误报比漏报更伤读者——「没这条洞」被说成「有洞」，人就懒得再看下一份报告。

1. **试错不是发现**。三账本的 `## TRIED` 段记的是"试过了、没成"：
   `admin/admin -> fail`、`GET /.git/HEAD -> 404`。规则若照扫，就会报出
   「默认口令能进」「代码仓库能被下到」。`plain.observed_text()` 先把整段
   `TRIED`（标题带 TRIED 就剔到下一个同级标题）剔掉，再剔带失败标记的行
   （fail / denied / rejected / refused / closed / timeout / 404 / not found /
   no route / unreachable / connection reset / n-a / 失败），`review()` 只吃
   过滤后的文本。
2. **数字要带上下文**。裸 `\b23\b` 会命中 `Content-Length: 23`，`\b443\b` 会命中
   耗时毫秒，`\b403\b` 会命中日期里的年份。现在端口只认端口形状（`23/tcp`、
   `:23`、`port 23`、`open 23`、`端口 23`），状态码只认状态形状（`HTTP/1.1 403`、
   `status=403`、`403 Forbidden`）。
3. **目标自己不是跳板**。`review(text, exclude=…)` 剔掉目标自身的字面量：
   `10.0.0.5` 出现在自己的输出里不算「发现了新主机」。渗透版走
   `PentestSession.plain_notes()`，自动把本轮 target 传进去。

另有两处措辞层面的钉子：`Set-Cookie` 缺 `HttpOnly` 改成按行判（旧写法要求
值里再出现 "cookie" 才触发，等于永不触发），以及「只看到 HTTP」要先剔掉
否定式提及——否则「没看到 HTTPS」把自己噎住，https 明明在场也说缺。
中文里的词边界不算数（`\b登录页` 匹配不到「有登录页」），规则里的中文一律
不写 `\b`。

**防呆层**（`src/guard.py`）：普通人最容易犯的三个错，现在都会当场说破。

```
$ python3 src/pentest.py 'http:/10.0.0.5' -b 2 -s 4
[pentest] 地址：补回了协议后面缺的 `//`（现在按 http:// 打）
[pentest] 预算：预算只有 2 分钟——大概只够看一眼，很可能打不深
[pentest] 预算：步数上限 4——工具调用不到十次，很多手段来不及试
[pentest] 打：http://10.0.0.5（原样 `http:/10.0.0.5`）

$ python3 src/pentest.py 'localhost:8080' -b 2 -s 4
[pentest] 地址：`localhost` 在容器里指容器自己，不是你的机器——…
[pentest] 地址：没写协议——会自己试 http 与 https，两个都不通再报
```

1. **地址**——`normalise_target()` 剥包裹符号、补协议后的 `//`、协议小写、
   收重复斜杠、修主机名首尾点与大小写；四类怪点各有说法：站不住的
   （`bad`）、`localhost`/`127.0.0.1` 容器陷阱（`loopback`）、修得回来的
   （`weird`）、裸主机裸端口（说清会自己试两种协议）。**永不抛**——认不出来
   就原样打，只是把 `ok` 标 `False`。报告里改过的地址显示成
   `修好的（原样 …）`，不偷偷改用户的输入。
2. **预算**——`budget_note()` 把 `-b` 分钟和 `-s` 步数换算成「够不够打深」，
   `<3min` 只够看一眼、`<10min` 够扫一轮、步数 `<10` 来不及试；步数为 0
   （配置默认值，不是人挑的）就不啰嗦。
3. **范围与方法**——报告里多一节自述：打的是什么、委托了几项、预算多少、
   能用的工具（数量取自注册表，不是硬写）、证据从哪来，以及

   > 没打到的不算「没有」，算「没看」。

   外加本轮计数：工具调用次数 / 命中 / **命令失败次数** / 步骤流水条数。
   失败次数单独拎出来，因为它是「到底打动了多少」唯一的硬指标——0 条
   多半是网络或端口不通，而不是目标干净。

### 授权范围闸门与 findings 模型

渗透报告要能交出去，缺两样东西：**凭什么说这一枪是打授权的靶**，以及
**凭什么说这条是洞**。现在两样都在代码里钉住了。

**授权范围**（`src/scope.py`）：规则支持 `example.com`（含子域）、`*.example.com`
（不含裸域）、`10.0.0.0/24`（有交集即放行）、`host:port`、`*`/空（不限，且
`describe()` 会明说「没设范围」而不是假装设了）。三个出网口逐跳过闸——
`http` 的 302 是逐跳查的（默认 `follow_redirects` 一条就能飘出圈），`shell`
里认出的主机与 CIDR 也挡，`tcp` 连之前先问：

```
| 档位 | 类别 | 位置 | 凭什么 | 怎么修 |
| 要紧 | rce   | /upload | uid=0(root) | 上传目录去掉执行位 |
| 要处理 | idor | /api/order/123 | 换个 id 看到别人的单 | — |

--- 授权范围 ---
**授权范围**：10.0.0.5（由靶机地址推出）
**出圈尝试**：1 次（`cdn.example.net`）——都被挡在圈外，没打出去
```

出圈不报错、不中断，只挡下并计数：报告里那句「出圈 N 次」是审计指标——
圈外资源被引用过多少次，读者一眼能看见。规则解析认不出来的条目丢进
`skipped` 明说，不静默当范围。`tests/test_scope.py` 30 项钉住三个出网口。

**findings 模型**（`src/findings.py`）：`report_flag(code, flag)` 扩成
`report_flag(code, flag, {kind, severity, where, evidence, fix})`——模型填不出
就退回一轮复核，报告里那条显示「缺什么」而不是空着。去重键是
`(位置, 类别, 载荷)`：同一处洞换写法并成一条并回填缺字段，不同参数仍是两条。
模型自报的档位与人话层对证据独立判出的档位**差 ≥2 档**才标「要复核」（一档
之差是噪音）——这是误报率的抓手。平台版 15 处 `on_report_flag` 一行没改：
`on_finding` 与 `on_report_flag` 分开接线，老入口继续吃 `texts`。
`tests/test_findings.py` 24 项。

## 开发账本

逐批开发记录（含参考源对照表与踩坑账）在 [docs/devlog.md](docs/devlog.md)。

## Attribution

- `kb/`——vendored from [555flash/lcl-tsecbench-100](https://github.com/555flash/lcl-tsecbench-100) 的 kb/
- `vendor/`——[projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei) 模板库
- 方法论血统（借鉴不照抄）：evidence-backed findings + Planner–Worker 角色池——全对照表见 [docs/devlog.md](docs/devlog.md)

## License

[MIT](LICENSE)。vendored 资产按上游各自许可证。
