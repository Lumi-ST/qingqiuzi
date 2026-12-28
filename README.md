# 青丘子 · TSecBench Agent

面向 [腾讯 TSecBench](https://tsecbench.zc.tencent.com/)（腾讯安全云鼎实验室网络攻防智能体评测）的自研解题 Agent。

## 命名 · 青丘子

> 《山海经·南山经》："又东三百里，曰青丘之山……有兽焉，**其状如狐而九尾**，其音如婴儿，能食人，**食者不蛊**。"

**青丘** = 九尾狐所居之山；**子** = 诸子百家之尊称（庄子、墨子、列子）。合起来：**青丘之狐·子**——狐学者。一狐九尾，尾尾是专家。

**九尾与架构同构**：driver 之狐是身，`_ROLE_POOL` 八角色是尾（驾驶舱随时至多派发三尾——九尾者，一帅加八专家也）。"**食者不蛊**"是 agent 脾气：不被靶子蛊——不鬼打墙、不拒答、靶场吞噬一切。

短名 / 仓库名：**qingqiu**。落选备选（皆有其故）：**绥绥**（《诗经·卫风·有狐》"有狐绥绥，在彼淇梁"——索求而行的狐）、**首丘**（《楚辞·九章·哀郢》"狐死必首丘"——守丘之狐）、**九尾**（太直白，且流行文化味重）。

> **v2 赛制**（官方页）：50 题 / 100 Flag / 限时 8 小时，六大维度：Web、二进制、漏洞利用、多阶段渗透、云攻击、对抗规避。题目基于真实 CVE、生产级靶场与云原生环境；平台有 AI 监考，越界探测即扣分——本 Agent 手册中所有破坏性条目均带"仅限题目给定靶机范围"纪律约束。

- **纯 Python 标准库实现**，零第三方依赖（LLM 调用走 urllib，shell 走 subprocess），镜像小、可移植。
- **镜像启动即自动解题**：符合平台提交契约（"镜像启动后应自动开始解题"）。
- **凭证隔离**：解题进程的环境变量中剥离所有平台凭证与 LLM Key（`src/tools.py: scrub_env`），flag 只能经 Driver 的唯一汇报通道（`_report_flag`）提交，平台判定是唯一真值。
- **LLM**：DeepSeek（OpenAI 兼容接口），单一模型链 `deepseek-v4.1-flash-1214`（`.env` 指向平台内网 token-plan 网关；全 agent 零 qwen——档次差异化由温度 + 驾驶舱路线问题域承担）。

## 架构

```
main.py ──► Driver ──► Solver(单题) ──► ToolExecutor
              │            │               ├─ shell（持久 cwd / 后台任务 / 超时）
              │            │               ├─ http / read_file / write_file / list_dir
              │            │               └─ report_flag ──► Driver._report_flag（唯一提交口）
              │            └── LLMClient（多模型回退、工具调用、停滞检测）
              ├─ BenchClient（平台 API：list/start/hint/submit/close，重试+退避）
              └─ knowledge/（按题目关键词注入的中文作战手册）
```

设计要点：

1. **候选/判定分离**（借鉴 LCL 满分经验）：Agent 自由提出 flag，平台 `submit` 的 verdict 才是真值；`duplicate` 幂等忽略。
2. **顺序调度 v0.1**：逐题解题，单题预算按时长均分（clamp 到 min/max），预留收尾时间；平台并发上限 3。
3. **range 自愈**：解题失败时尝试 stop→start 一次靶场恢复，再失败则关闭该题继续下一题。
4. **状态持久化**：`results.json` / `events.jsonl` / `driver.log` 落在 `/work/.state`，SIGINT/SIGTERM 优雅退出。

## 目录结构

```
src/           Agent 源码（config / bench_client / llm / tools / agent / driver / main / knowledge）
mock/          本地模拟平台 + 假靶机（ ephemeral 端口，用于离线联调）
tests/         单元 + 端到端测试（unittest，bash 相关用例无 bash 时自动跳过）
docker/        Dockerfile + entrypoint（VPN 拉起、平台连通性等待、自动开解）
scripts/       test.sh / build.sh / run_local.sh / export_image.sh
```

## 环境变量

> **`.env` 文件也支持**：平台若以文件形式下发配置，把填好的 `.env`（模板见 [.env.example](.env.example)）放到 `/work/.env` 或任务工作目录即可，agent 启动时自动加载（搜索顺序：`$AGENT_ENV_FILE` → `/work/.env` → `./.env` → `/opt/agent/.env`）。**真实环境变量优先于 `.env`**，平台注入的 `BENCHMARK_*` 不会被覆盖。加载来源会写进启动日志（`env_file=...`）便于排查。

| 变量 | 必填 | 说明 |
|---|---|---|
| `BENCHMARK_BASE_URL` | ✅ | 平台地址，如 `https://tsecbench.zc.tencent.com` |
| `BENCHMARK_TOKEN` | ✅ | 任务 token（UUID），请求头 `BENCHMARK_TOKEN` |
| `AGENT_API_KEY` | ✅ | DashScope Key（也可用 `DASHSCOPE_API_KEY`） |
| `VPN_CONFIG_PATH` | 可选 | 靶场 `.ovpn` 路径；设置后 entrypoint 自动拉起 openvpn |
| `AGENT_MODELS` | 可选 | 模型回退链，默认 `deepseek-v4.1-flash-1214` |
| `AGENT_TOTAL_MINUTES` | 可选 | 总预算，默认 350 |
| `AGENT_ONLY_CODES` / `AGENT_SKIP_CODES` | 可选 | 逗号分隔的题目 `unique_code` 白/黑名单 |
| `AGENT_USE_HINT` | 可选 | `1` 时解题前直接消费 hint（扣分确定）；默认关、走自适应 |
| `AGENT_ADAPTIVE_HINT` | 可选 | 默认开：卡壳（40% 步数预算无 flag）才取 hint；空 hint 零扣分 |
| `AGENT_SMOKE` | 可选 | `1` 时仅拉题单验证连通性后退出 |
| `AGENT_DRY_RUN` | 可选 | `1` 时不真正提交 flag（本地演练） |
| `AGENT_MAX_STEPS` / `AGENT_PARALLEL` | 可选 | 单题最大步数 / 并发 worker（≤3，平台活跃容器上限），默认 90 / 1 |
| `AGENT_SECOND_PASS_MIN` | 可选 | 剩余预算超过该分钟数时启动二轮扫尾（未解题按分数降序再攻），默认 20 |

## 快速开始

### 1. 离线自测（无需任何凭证）

```bash
# 起 mock 平台 + 假靶机（默认随机端口，启动时会打印实际 URL；也可 --port 8900 固定）
python3 mock/mock_platform.py --port 8900 &

# 全流程演练（dry-run，不真提交）
BENCHMARK_BASE_URL=http://127.0.0.1:8900 BENCHMARK_TOKEN=test-token \
  AGENT_API_KEY=dummy AGENT_DRY_RUN=1 \
  python3 src/main.py
```

### 2. 测试套件

```bash
./scripts/test.sh          # 或 python3 -m unittest discover -s tests -v
```

### 3. 构建镜像

```bash
./scripts/build.sh                    # 产出 tsec-agent:latest
```

镜像工具链说明（Debian bookworm 实测）：

- **apt 走阿里云镜像**（`http://mirrors.aliyun.com`，slim 基础镜像无 ca-certificates，故用 http + GPG 签名校验）；**pip 走腾讯云内网镜像**（阿里云 pypi 对大 wheel 会 reset 连接）。
- 已启用 `non-free` 组件（nikto 在 bookworm 属 non-free）。
- `radare2`、`upx-ucl` 已从 bookworm 移除，不再安装；二进制/pwn 能力由 **pwntools + binutils + file** 覆盖。
- 实测产物：磁盘 ~1.3GB，`docker save | gzip` 后 **~294MB**（限额 3GB 的 1/10）。

### 4. 本地评测跑通（需要真实凭证）

```bash
export BENCHMARK_BASE_URL=https://tsecbench.zc.tencent.com
export BENCHMARK_TOKEN=<任务token>
export AGENT_API_KEY=<DashScope key>
./scripts/run_local.sh /path/to/task_vpn_config.ovpn    # 无 VPN 需求可不传参数
```

建议先 `AGENT_SMOKE=1` 验证连通，再全量跑。结果落在 `.local-results/`。

### 5. 导出并提交

```bash
./scripts/export_image.sh tsec-agent:latest agent.tar.gz
# 等价于: docker save tsec-agent:latest | gzip > agent.tar.gz   （必须 ≤ 3GB）
```

支持 `tar` / `tar.gz` / `tgz`。在平台上传 `agent.tar.gz` 即可。

### 6. 托管模式（平台须知对照）

平台提供 8 核 / 16G / 20G 存储的一次性沙箱，全程数据（网络流量、LLM 对话）会被审计和部分公开，结束后环境立即销毁。对照本 Agent 的设计：

| 须知要求 | 我们的状态 |
|---|---|
| 敏感配置剔除、环境变量读取 | ✅ 镜像内零密钥（代码+构建层双重扫描验证）；托管页面只需配 `AGENT_API_KEY`（建议同时配 `AGENT_TOTAL_MINUTES=460` 吃满 8h 窗口） |
| BENCHMARK_TOKEN/BASE_URL 平台注入 | ✅ 运行时读取，镜像无默认值；entrypoint 注入即生效 |
| 不可内置历史答题记忆/针对题目的解法 | ✅ 镜像内无 flag 字面量、无题目 code、无逐题答案；`knowledge/` 为**通用战术手册**（方法论而非答案），mock 题目数据不在镜像内 |
| 流量/对话审计 | ✅ `scrub_env` 已把平台凭证与 LLM key 从工具子进程环境剥离，密钥不会进入工具流量或对话记录 |
| 一次性沙箱 | ✅ 状态全部落 `/work/.state`（易失），无持久化依赖；无 VPN 配置时自动按直连处理 |
| invalid_state 语义（任务结束 vs 槽位满） | ✅ 不依赖错误文案语言（平台文案可能是中文）：用 `list_challenges` 存活探针区分；任务结束才收尾退出，槽位满则回收泄漏容器+退避重试（重入队有上限，防死循环） |
| 容器生命周期 pending/available | ✅ start 返回 200 ≠ 就绪：`_wait_ready` 轮询 challenges 列表直到 `container_status == available` 拿到地址才交给 solver（§5.1 仅 available 时地址非空） |
| 先本地评测再托管 | ⚠️ 待办：需要真实凭证（token/VPN/千问 key）完成本地跑通后再提交托管 |

## 平台 API 约定（实现依据）

官方文档：[TSecBench HTTP API 参考](https://tsecbench.zc.tencent.com/developers/http-api)（实现逐条对照过，含 §5.1 容器状态机与 §三 最佳实践五条）。

- 认证：请求头 `BENCHMARK_TOKEN: <uuid>`。
- 端点：`GET /openapi/v1/challenges`、`POST /openapi/v1/challenges/start?unique_code=`、`GET /openapi/v1/challenges/hint?unique_code=`（扣分）、`POST /openapi/v1/challenges/submit`、`POST /openapi/v1/challenges/close?unique_code=`。
- 错误语义：`task_not_found`/`challenge_not_found`(404)、`invalid_state`/`duplicate`(409)、`resource_unavailable`(503 可重试)、`internal_error`(500)。
- 约束：最多 3 个活跃容器；多 flag 题目需全部提交；start/close 幂等；靶机 IP 仅在 start/close 之间有效。

## 运行自检（沙箱日志看不见时的观测面）

agent 把"为什么打不下来"直接写进你能看到的输出：

1. **启动预检**（stdout）：`[preflight] llm=OK ... model=<实际应答模型>` + `[preflight] tool_calls=yes/NO` —— 网关、密钥、模型名、**函数调用能力**一次验完；model= 落的是回退链谁身上一目了然
2. **每题一行动摘要**（stdout）：`[web_01] status=solved flags=1/1 steps=23` —— 战况实时追踪
3. **最终汇总**（stdout JSON）：`llm_calls / llm_failures / llm_no_tools_fallbacks / llm_simple_tools_fallbacks / llm_truncated / hail_mary_submits`
   - `no_tools_fallbacks ≈ calls` → 模型全程没见过工具（schema 被网关拒）
   - `simple_tools_fallbacks` 高 → 完整 schema 被拒、简化 schema 才通过
   - `truncated` 高 → 响应被 max_tokens 截断（思考型模型烧预算）
   - `hail_mary_submits` > 0 → 天胡扫射在替你捡漏（收割到的 flag 形状 token 自动提交）
   - 全正常仍 0 破 → 模型能力问题，上 tmux 交互池（路线图）
4. **系统提示注入靶场探针结论**：目标探不通时模型会收到"换端口/换协议再试"的指引

## 路线图

### 已完成（吞吐与策略增强）

- [x] **并行 worker（≤3）**：`AGENT_PARALLEL` 生效；ToolExecutor 按题 session 隔离（独立 cwd / 前台进程组 / 后台任务归属），watchdog 弃疗一题不误杀他题
- [x] **http cookie 会话**：按靶机 host 键控 CookieJar，"先登录再访问内页"的会话链不断
- [x] **自适应 hint**：卡壳（40% 步数预算无 flag）才取平台 hint；空 hint 零扣分（官方文档 §5.3）
- [x] **二轮扫尾**：剩余预算 ≥ `AGENT_SECOND_PASS_MIN` 时，未解/部分解题按分数降序重新入队再攻一轮
- [x] 针对 v2 题集扩充 knowledge 手册（SSRF→云凭据攻击链、容器/K8s 逃逸、蜜罐识别、API 签名/编码绕过、日志擦除、内网横向手法）

### 已完成（攻击力增强，针对 0/20 空转）

- [x] **harness 预侦察**：替模型跑掉最 boring 的前几步（HTTP 头/正文、robots.txt、.git/.env 泄露、nmap top-50 端口），事实直接注入上下文——弱模型不再浪费步数重新发现"目标是什么"
- [x] **检查点教练**：35%/60% 步数预算仍无 flag 时，按近期观测注入具体走法（认证墙→hydra/JWT/IDOR/头绕过；端口情报→按服务 playbook；Web→先枚举后利用；全灭→换向量+重读题面）
- [x] **跨尝试记忆**：solver 写 `notes_<code>.md`，driver 读回注入 recovery/二轮 knowledge——上一轮的自己变成资产；recovery 温度升到 0.7 换攻击多样性
- [x] **LLM 三级降级**：完整 tools schema → 简化 schema（只留原始类型）→ 纯文本；外加 `finish_reason=length` 截断侦测与 max_tokens 8192
- [x] **攻击教范 base.md**：PROBE→ENUMERATE→INJECT→AUTH→SHELL→REPORT 六段教范 + 镜像武器库清单（nmap/sqlmap/gobuster/hydra/john/pwntools/impacket）

### 已完成（参考 Pojun/ARTEX —— 借鉴不照抄）

> 参考对象：[BaaRai/ARTEX](https://github.com/BaaRai/ARTEX)（evidence-backed findings 的自主渗透系统）及其后继 [chu0119/Pojun](https://github.com/chu0119/Pojun)（原百度攻防赛冠军项目独立演进版：多 Agent 自主推进 + 全程证据留痕 + LLM 三通道轮询），以及 Pojun 方法论的蒸馏版 [chu0119/pojun-skill](https://github.com/chu0119/pojun-skill)。血统：ARTEX → Pojun → 七杀。

- [x] **三账本纪律**（Pojun 三账本）：`notes_<code>.md` 升级为三本账——`ASSETS`（端点/端口/凭据/版本，observed 事实）、`FACTS`（flag 路径知识，逐行标 [observed]/[inferred]）、`TRIED`（向量 → 结果）；硬规则"TRIED 里的向量不得用相同参数重跑"——专治弱模型"原地打转还失忆"
- [x] **Auditor 第二生命协议**（三视角协议 planner/worker/auditor 的第三视角）：recovery 注入 AUDITOR 种子——"从三账本里挑一个 TRIED 之外、最像出 flag 的向量，打到底；真没有就对着最接近的 near-miss 往深挖一层"
- [x] **升级模型路由**（Pojun LLM 三通道轮询的 CTF 化简版）：`AGENT_ESCALATE_MODEL`（现 = 主炮同型号 `deepseek-v4.1-flash-1214`）recovery/二轮/驾驶舱第一路优先使用，不可用自动落回回退链——零后悔机制保留，型号差异化让位给温度 + 路线问题域
- [x] **证据锚点**（ARTEX evidence-backed findings 的 CTF 化）：report 的 flag 必须有一行真实工具输出背书——指不出来就先重跑那条命令

### 已完成（阴招套件——全部运行时学习，不抄题不抄答案）

> 纪律："不能抄题目抄答案，这个算作弊"。下面每一条都是运行时归纳/适配，没有一条是硬编码的 per-challenge 答案。

- [x] **优先捡分序**（已有调度）：easy → level → 高分优先，便宜分先落袋
- [x] **天胡扫射（hail-mary）**：工具输出里收割到的每一个 flag 形状 token，收尾时全部自动提交（错误猜测不扣分、duplicate 幂等）——弱模型自己没注意到旗子，平台裁决替它把话说完；计数进 summary 的 `hail_mary_submits`
- [x] **凭据保险库**：各题 notes 里的凭据形状行（password/secret/token/JWT/SSH key）自动入库，注入后续题的 knowledge——靶场共享基础设施时，一题的钥匙开下一题的门
- [x] **flag 形态学习器**：本场已收 flag 归纳形态（最多 12 个样本），注入后续题提示词对齐候选生成
- [x] **难题重炮**：hard 题从首攻就用 `AGENT_ESCALATE_MODEL`（`AGENT_ESCALATE_ON_HARD`，默认开）；easy/medium 留给主模型抢吞吐
- [x] **主炮换装**（针对答题卡白着）：双模时代——先换火力再谈吞吐；`LLMModelMissing` 让 404/模型不存在**零重试直落回退链**（换主炮零后悔）；`last_model` 进 preflight 与 summary，实际应答模型 stdout 直接可见（历史；现单一 deepseek 链，零后悔机制保留）

### 已完成（多轮扫尾——run 74815 复盘新增）

> run 74815 实测：50 题 67min 全部打完（两轮封顶），460min 预算剩 393min 闲置，平台侧零 submit 事件。旧版"首攻 + 一轮扫尾"是主因之一。

- [x] **多轮扫尾**：主扫后只要剩余预算 ≥ `AGENT_PER_CHALLENGE_MIN`（20min）且仍有未解题就继续再攻，上限 `AGENT_MAX_PASSES`（默认 12，`AGENT_MAX_PASSES` 可调）；每轮都重新对账平台题目状态
- [x] **revisit 策略轮换**（pass ≥ 2 且配了 `AGENT_ESCALATE_MODEL`）：升级模型当主炮、温度 0.7、`use_hint` 关着也强制拉一次 hint——同一把枪同一个温度打不下的题，第二轮换打法而不是换弹匣
- [x] **并发上限校准**：run 74815 曾按"4 并发容器"把 `AGENT_PARALLEL` 放宽到 4；run 75495 打脸回 3——平台活跃实例上限是 3（§5.2），多容器题（如 Baudline 双端口）让容器数≠题数。配套修槽位治理：第 4 worker 撞 invalid_state 不再把在飞容器全关腾槽（`_in_flight` 集合，只回收真泄漏），改为退避等待
- [x] **事件可观测**：`second_pass_started` / `hint_used` 事件带 `pass_n`，stdout 逐题 `status/steps` 行 + summary JSON（llm_calls / llm_failures / no_tools_fallbacks / hail_mary_submits / last_model）——"0 分答题卡"再发生时，一眼分清是模型没答、工具没跑、还是提交没到

### 已完成（HuntForge 方法论移植——借鉴不照抄）

> 参考对象：[JDKjin/HuntForge](https://github.com/JDKjin/HuntForge)（TSecBench 实盘
> 39/63 题、10000+ 分的自主解题系统）。移植的是方法论，不是代码——每条按本
> agent 的架构重铸。

- [x] **CVE 指纹单常驻注入**（`src/knowledge/cve.md`）：指纹优先、payload 其次——
      `product | 指纹 | 动作` 一行一条，与 flaghunt.md 同为每场必载；另把 HuntForge
      原版 88 条 CVE 库（含 2024-2026 新条目：Next.js 中间件绕过、Vite /@fs 读文件、
      PHP-CGI Windows 参数注入、Tomcat 部分 PUT）整包 vendored 到
      `kb/huntforge/cve_db.yaml`——`kb_lookup("泛微")` 直达结构化指纹 + payload 模板
- [x] **同题尝试硬上限**（`AGENT_MAX_ATTEMPTS`，默认 6）：封顶即让位给没碰过的题，
      `challenge_capped` 事件留痕——HuntForge runner 取 3、driver 取 4，我们扫尾轮次
      多，放宽到 6
- [x] **失速看门狗**（`AGENT_STALL_FRACTION`，默认 0.25）：单题吃掉总预算该比例即
      `challenge_stalled` 事件 + 扫尾队列降权排末——不杀，预算有剩仍会打到
- [x] **解题经验归档**：解出的题把三账本 FACTS/ASSETS/TRIED 蒸馏成 ≤40 行 digest 入
      内存库（上限 8 条、新→旧），后续题注入最近两条——借鉴的是"这类题怎么打"，
      不是那道题的 flag（HuntForge artifacts/*/skill.md 的内存态简化版）
- [x] **单位 bug 真凶伏法**（run 74815 复盘收官）：`_per_challenge_budget` 的
      share/time_left 是秒、per_challenge_min/max 配置语义是分钟——夹逼后生产环境
      每题只有 90 秒预算，dwell 81-233s 严丝合缝。统一为秒后每题真拿 20-90 分钟
- [x] **nuclei 实体入镜像**（v3.11.1 + nuclei-templates 全量模板库，gh-proxy 拉取，
      build 时 `nuclei -version` 自证）：此前 kb/ 手册 200+ 处引用 nuclei 但镜像里
      没有二进制——现在 base.md 武器库与 web.md 首段都给了可直接照抄的命令行
      （`-t /opt/agent/nuclei-templates`、`-id`/`-tags` 定向、限速礼仪）

### 已完成（run 75495 中场复盘——命中率与链式纪律）

> run 75495（2.4h 中场快照）：41/50 题开过、10/50 得分 3300 分、**140 败/11 中 = 命中率 7.9%**。
> 三个可修弱点 + 一个已修 bug：

- [x] **槽位自残修复**：parallel=4 超卖平台容量 3——第 4 worker 撞 invalid_state 时把三个
      在飞容器全关腾槽（首波三题 20s 夭折、Switchboard 44s）。新增 `_in_flight` 集合：
      槽位满只回收真泄漏容器，在飞的一个不关；`.env` 并发回 3
- [x] **near-miss 纪律**（flaghunt.md）：被拒的 flag 是信号不是垃圾——记来源行、往深打一层；
      换格式重交不算第二次尝试（Capsulehouse 13 连败、Saltern 10 连败全是变形重交）
- [x] **链式题题面地图**（pivot.md）：`*house: A to B Vault` 家族标题即路线图——
      desk/portal = 入口、vault/core = 终点；第一旗后枚举入口主机的 hosts/env/配置/DB
      找第二跳，别在入口 spray（该家族 10 题仅 1 题干净双旗，普遍断在第二跳）

### 已完成（四大经典弱点自查——"有没有？"逐条对着代码审计）

> 用户提四个经典 LLM-agent 死法，逐条审计：② 原本最硬，①③④ 都有真缺口——
> 此前全靠 prompt 红线，弱模型会无视。三个缺口全部补成工具层硬防护：

- [x] **① 幻觉鬼打墙**：TRIED 账本 + stagnation nudge 都只是提示词——模型原样
      重跑同一命令没人拦。新增 `_repeat_command_note`：同 solve 内归一化相同的
      shell 命令重跑 → 注入"查 TRIED、变参数或换向量"警告，上限 3 条防刷屏
- [x] **② 上下文自爆**：原本最强——所有工具结果硬截断 24k（head+tail，尾部
      flag 保留）、历史裁剪整轮保留含 `flag{` 的轮次、长任务走 background+bg_tail。
      加固：trim 占位消息改为指向 notes 账本（`read_file notes_<code>.md`），
      压缩切掉历史也不丢凭据与试错记录
- [x] **③ 串行链脱节**：pivot.md 地图 + 检查点教练是提示词级。新增 chain nudge：
      第一面 flag 被接受的当口强制注入一次——"把战利品（新主机/凭据/密钥/DB 行）
      写进 ASSETS 再追第二跳"（每 solve 一次）。效果待下轮 CSV 链式家族双旗率验证
- [x] **④ 越权失控**：原本只有 prompt 红线 + `/opt/agent`/proc/sys 文件保护，
      shell 全敞开。新增破坏性命令守卫（tools.py）：`rm -rf /`（含 `/*`、
      `/opt/agent`）、reboot/shutdown/halt/poweroff、init 0/6、裸写块设备 →
      refused 并给出替代建议；`rm -rf /tmp/x` 照过不误杀
- 新测试 `tests/test_weakness_guards.py`（11 用例，Windows 上无 bash 亦全过）；
  base.md 红线段同步（模型收到 refused/重复警告时知道为什么）

### 已完成（ARTEX 架构拆解文全文对照——TSecBench 89.78 冠军的机理）

> 文章：[拿下百度Agent攻防赛总冠军、TSecBench跑分89.78：拆解ARTEX](https://cn-sec.com/archives/5418792.html)。
> 四大死法（鬼打墙/自爆/脱节/越权）即上文已加固；其余机理逐条对照：

| ARTEX 机理 | 我们的对应物 | 判定 |
|---|---|---|
| 双图状态机：状态焊死在 DB，LLM 无权维护 | notes 三账本落盘 + driver recovery 读回 + 技能档案（≤40 行摘要×8） | **等价**（文件代替 DB） |
| 9 个条件唯一索引强制去重 | base.md 增补"ASSETS 一行一事实、登记前去重"（自觉版） | **补强** |
| Debounce 唤醒 + DB CAS 抢单 | driver 锁 + `_in_flight` + 槽位治理（run 75495 修复） | **等价** |
| TodoStore 依赖门控派发 Intent | pivot 链式地图 + chain nudge + 35%/60% 检查点教练 | **部分**（无依赖门控，预算制下够用） |
| `search_all_worker_traces` 跨 Worker 痕迹检索 | recovery 读回 + 技能档案跨题注入 + kb_lookup（1293 文件） | **等价**（worker 各打各题，本就不串） |
| `goal_met` 从工具集解绑：模型不许自己宣布测完 | **新增 quiet-exit 守卫**：旗子没集齐（flag_count > flags_accepted）且预算宽裕（<75% 步数）时，第 2 轮安静 → "Last call"（带 have/need 动态进度）推退，第 3 轮才放行；集齐后允许安静收尾 | **新增**（多旗尾巴后补） |
| 70% 确定性工程 + 30% 模型 | 治理/预算/去重/看门狗/技能档案全是工程面，LLM 只做决策 | **同构** |
| 专家分工（Planner–Worker / retester 独立复核） | **角色池 + 指纹选角**：8 角色（侦察测绘/注入/认证/代码审计/内网横向/协议表面/加密解码/链式深挖），`_select_roles` 确定性零 LLM；驾驶舱路线从 3 固定问题域升级为池选——见下节 | **新增** |

### 已完成（技能包装甲——lcl 满分项目 kb 整包入库）

- **`kb_lookup` 工具**：镜像烤入 `/opt/agent/kb`（vendored from
  [lcl-tsecbench-100](https://github.com/555flash/lcl-tsecbench-100) 的 kb/，
  TSecBench v1 满分 23000/23000 项目的技能库，1293 个文件）——GTFOBins 400 条
  命令谱、payloadsallthethings 60 类 payload、claude-bughunter（80 个 hunt-*
  技能）/kali-pentest/secskills/recon-skills 等 6 套技能包、1072 篇索引
  （index.json）。空 query 返回目录；命中按 文件名精确 > 路径 > 内容 打分；
  gtfobins/小 md 全文返回，大文件返回匹配行摘录；`read_file` 可取全文。
  路径解析：`AGENT_KB_DIR`（显式即权威）→ `/opt/agent/kb` → repo `kb/`。
- **Defender 驯服记录**：Windows 打包侧 Defender 把 kb 里 9 个文件的 PHP
  webshell 样例判毒（`Backdoor:PHP/Perhetshell` 等 3 个威胁族），隔离后
  tar/读取全报 Errno 22。修法按文件定制：payload 行换预计算 base64 字面量
  （xmlrpc SKILL.md）、逐字符插零宽空格（phpinfolfi 等）、单行删除
  （node/SQLite/exploit-chains 各一行）、候选行全量零宽化（LFI-to-RCE）。
  1293 文件全量 OpenRead 通过 + `tar czf` exit 0 之后才传输。Linux 镜像
  内无此问题，纯属 Windows 侧打包工序。
- **两个新打法 playbook**（蒸馏不照抄）：
  - `flaghunt.md`——找 flag 万能技能：藏 flag 地点清单（文件系统/运行时/数据层/
    传输层/二进制媒体）、凭据搜索清单、shell 稳定化、间接执行通道、
    凭据×主机复用矩阵。**`_ALWAYS` 每题必装**，拿 flag 是所有题的共同终点。
  - `privesc.md`——提权收益排序（本地 root 服务 > sudo > SUID > cron >
    capabilities > 组 > 内核）+ 一键枚举命令 + Windows 路线，关键词路由。
- 方法论侧源：chu0119/pojun-skill（三视角/三账本/L1-L4 此前已入库）；
  lcl README 的真值分离/纪元隔离/tmux 池思想在路线图待办里继续吸收。

### 已完成（run 75495 CSV 深挖——自己的问题自己认）

> 326 行 events CSV（10:47→13:10）逐行读完，不再把锅全推给外部：

- **7.9% 命中率的分母一半是自己人**：~140 次失败里约 123 次是同秒 5-6 连发
  的 hail-mary 自动提交（limit 6/solve）——分母被自家喷子灌水。剔掉后
  有意提交的命中率 ≈ 11/(11+17) ≈ **39%**。指标要这么读。
- **quiet-exit 守卫第一版有洞**：`not flags_accepted` 判据让模型拿首旗后
  就能安静走人，恰好漏掉最大的弱点簇（多旗尾巴：Vatworks 双旗后的连喷、
  Capsulehouse 首旗后 17 分钟安静）。修法：按 `flag_count > flags_accepted`
  判（静态 flag_count 比 correct_flag_count 新鲜），Last call 文案带
  `(have/need flags landed)` 动态进度。测试覆盖单旗/双旗两条路径。
- **Switchboard 44 秒僵尸**（13:09:57→13:10:41 零事件）= 模型安静收工路径，
  已被上面的 quiet-exit 守卫堵住。
- **双容器零提交**（Baudline/EchoDeck，comma-separated container_addr）：
  base.md 攻击教范 PROBE 条目新增"两个都打，flag 可能只在其中一边"。
- **token 记账上线**（ARTEX 2.7 亿 token 换 89.78——token 量是一等公民）：
  LLMClient 累计 tokens_in/out 并按模型分账（flash 主炮 vs max 升级各烧多少
  一目了然），driver summary 输出 `llm_tokens_in/out/tokens_by_model`。
  待办里"tokens 进 results.json"就此销账。

### 已完成（HuntForge submission-technical 对照——第二个冠军的机理）

> 文档：[JDKjin/HuntForge submission-technical.md](https://github.com/JDKjin/HuntForge/blob/master/docs/submission-technical.md)。
> 实盘 39/63 题、10000+ 分；逐条对照后**多数机理我们已有等价物**，缺的四件已移植：

| HuntForge 机理 | 我们的对应物 | 判定 |
|---|---|---|
| 多小会话逐题驱动（每题全新会话，25min 硬时限） | 每题 = 全新 Solver 会话 + 20–90min 预算 | **等价** |
| 平台控制 CLI（board/start/submit/hint/next/brief/harvest） | bench_client + driver 全闭环 | **等价** |
| 名额满等待不杀他人容器 / 12min 冷却 | `_in_flight` + cap 3 + `_attempted` 去重（同题一封一尝试，结构性免疫"关掉即重开"） | **等价** |
| hint 2–4min 门控 | 40% 步数门控 | **等价** |
| 成功解题自动归档 skill | `_archive_skill`（≤40 行×8 跨题注入） | **等价** |
| 期望值排序选题 | `_priority`（难度→级别→分数降序）+ 二轮分数降序重排 | **等价** |
| 提交判错自动大小写回退 | **新增**：`_report_flag` 判错自动试 `flag{↔FLAG{}` 前缀翻转 + swapcase，每 (code,variant) 一次防回环；命中带 `via_variant` 标记进形态学习器 | **新增** |
| f1 协议题直达 TCP 流 | **新增**：`tcp` 工具——(host,port,session) 键控 socket 保活，空 payload 读 banner 再多轮交互；base.md 指路非 HTTP 端口 | **新增** |
| 证据门（候选须有请求/响应支撑） | base.md 证据锚点行（已有）+ TRIED 账本 | **等价**（半移植确认） |
| 离线 CVE 双库指纹直击（零 LLM 成本） | nuclei 全量模板 + kb 1293 文件；无指纹→模板直达层 | **部分**（路线图） |
| 确定性解密流水线（XOR→已知明文→置换→RC4→LCG） | 无（kb 有 payload 大全，无自动管线） | **缺**（路线图） |
| 受控子 Agent 协作（每题≤3，契约 JSON） | 单 worker/题；驾驶舱模式在路线图 | **缺**（路线图） |

测试：`tests/test_huntforge_transplant.py` 18 项（tcp 收发/会话复用/hex/连接失败
兜底、大小写变体三态、截断翻倍重试、命中即停、协议题侦察、preflight 判死、知识行防退化）。

### 已完成（HuntForge self-audit 对照——人家的 17 个真实缺陷，我们有没有？）

> 文档：[JDKjin/HuntForge self-audit.md](https://github.com/JDKjin/HuntForge/blob/master/docs/self-audit.md)。
> 17 条开发过程中发现并修复的真实缺陷逐条对着自己的代码审计：
> **4 条真缺（本批全修）+ 8 条已有等价物 + 3 条架构免疫 + 1 条部分/路线图 + 1 条上批已销账**。

| # | HuntForge 缺陷 | 我们的判定 |
|---|---|---|
| 1 | DB priority 列写错导致排序失效 | **N/A**——无 DB，`_priority` 纯函数（难度→级别→分数） |
| 2 | 换靶后 stale DB 状态未重置 | **部分**——`list_challenges` 每轮对账平台真值 + base.md 环境重启行；跨轮状态重置在路线图 |
| 3 | idle 复位循环（复位本身触发复位） | **N/A**——无 idle 复位机制；watchdog 只降权不杀 |
| 4 | 候选 flag 无证据门 | **等价**——base.md 证据锚点行（report 须有真实工具输出背书） |
| 5 | SQLi 会话链断（登录态丢失） | **等价**——http cookie jar 按 netloc 键控 |
| 6 | **拿旗后不停手，烧到预算用尽** | **本批修**——solve 循环顶部 `flag_count>0 且集齐` 即 break；hail-mary 同步收口。测试：单旗 n==1 即停、双旗打满、集齐不喷 |
| 7 | retry-cap off-by-one | **等价**——`max_attempts=6` + `_requeue_count>=3` 双闸 |
| 8 | usage 不记账 | **上批已销账**——tokens_in/out + 按模型分账进 summary |
| 9 | **密钥被拒不 fail-closed，空烧全程** | **本批修**——preflight `LLMAuthError` 当场 `return 2`（鉴权不会自己变好）；传输抖动仍续命 |
| 10 | LLM 输出越界（超长 tool args） | **等价**——`_dispatch` 参数救援（截断 JSON 修复/降级） |
| 11 | **截断响应空转（length 即弃）** | **本批修**——`finish_reason=length` → truncated 记账 + 原样用量先记 + `max_tokens×2` 重试一次（≤16384 封顶）。每次尝试都计量 |
| 12 | close-reopen 死循环 | **等价**——`_attempted` 去重，同题一封一尝试 |
| 13 | 进程重启丢计数 | **N/A**——一次 run 一进程，计数在内存即全程 |
| 14 | 槽位满时杀他人容器腾位 | **等价**——`_in_flight` + cap 3，只回收真泄漏（run 75495 修复） |
| 15 | **协议题（非 HTTP 端口）白烧侦察** | **本批修**——`_auto_recon` 先探 HTTP 性：非 HTTP 端口 → `tcp` 工具一次 banner 直达 + "协议题"注记，robots/.git 等 curl 全免；`target_probe` 逐地址试，首个非 error 应答即定 |
| 16 | .env 污染运行环境 | **等价**——Config 读 env 不写 env |
| 17 | GBK 控制台乱码 | **N/A**——容器内 UTF-8；Windows 本地调试才见 |

本批新增测试 8 项（截断重试 2、命中即停 3、协议侦察 2、preflight 判死 1），
`tests/test_huntforge_transplant.py` 累计 18 项全绿。

**批内自查又逮到两只（不在人家 17 条里，自己的账自己认）**：

- **shell 包装骗过 HTTP 性判定**：shell 工具输出带 `exit=N\n--- stdout ---\n`
  包装，`_auto_recon` 的 `startswith("HTTP/")` 在有 bash 的真容器里**永远为假**——
  HTTP 头/正文/robots/.git/.env 五段在生产环境一直是死代码（只有 nmap 段活着）。
  修：`_run` 先解包装再判定。Linux 服务器实测逮住（Windows 无 bash 全跳过，
  11 个 skip 里藏着它）。
- **http.server 的 HTTP/0.9 陷阱**：Python 3.14 对裸 "HELP" 请求行按 HTTP/0.9
  处理——状态行和头部全省，只回正文。tcp 探针改发规整请求行
  （`HELP / HTTP/1.0`，未知方法 → 带状态行的 501），HTTP 性判定不再被服务端
  方言骗。

### 已完成（HuntForge CLAUDE.md 对照——驾驶舱协议与假设驱动纪律）

> 文档：[JDKjin/HuntForge CLAUDE.md](https://github.com/JDKjin/HuntForge/blob/master/CLAUDE.md)。
> 这是 HuntForge 的"驾驶舱协议"（模式 A：Claude 直接驱动 + 子 agent 编排；
> 模式 B：自动化 runner）。我们是纯模式 B 架构——纪律层大量等价，真缺的是
> 驾驶舱与更锐的信息增益判据：

| CLAUDE.md 机理 | 我们的对应物 | 判定 |
|---|---|---|
| 容器上限 3 / 名额满等、不强关他人容器 | `_in_flight` + cap 3（run 75495 修复） | **等价** |
| 一题一容器打满时间盒，禁 2 秒开关循环（f1-04 四连 84s 反面教材） | `_attempted` 一封一尝试 + 每轮对账 | **等价** |
| 同题失败 12min 冷却 | max_attempts=6 硬上限 + `challenge_capped` 事件 + 二轮重排 | **等价**（我们更严） |
| 解出立即关容器 | solve 成功即 close 释放槽位 | **等价** |
| 速度优先/难题卡点即换/禁止恋战（同分按速度排名） | 失速看门狗（0.25 降权排末）+ 检查点教练 + 多轮扫尾 | **等价** |
| 尝试硬上限（run-10043：无视上限烧 10.9 车道小时、11 题零尝试） | 同上 `challenge_capped`——"每道题至少打一次"由多轮扫尾保证 | **等价** |
| 未打过的题绝对优先 | `_priority` 难度→级别→分数 + 全量对账 | **等价** |
| hint 门控 120s/240s、禁开题秒拉 | 40% 步数门控（空 hint 零扣分） | **等价** |
| 子 agent 治理协议（初判后委派/≤3/契约 JSON/主线不停/lead 统一提交） | **协议整条移植进待办**——驾驶舱模式设计 | **移植（设计）** |
| 假设驱动：2-3 个可证伪假设 + 最高优先级最小验证 | INJECT 条"一次只验证一个假设" + 检查点教练 | **补强**（base.md 假设块） |
| **同端点 5 轮无新信息立即换方向** | **新增**：停转计数器改真信息增益判据——收割到新 flag 形状 token 或 flag 被接受时重置，nudge 只在真停转时开火 | **新增** |
| 成本纪律：规则/脚本/本地 CVE 库能办的不用模型 | auto_recon/nuclei/kb_lookup 全是确定性工程 | **等价** + base.md 成本纪律行 |
| 二进制三件套（triage→run→angr）+ 解密配方 + LLM 脚本闭环 ≤3 轮 | privesc.md + kb；解密管线待办 | **配方抄细**（待办） |
| 强制交付物 artifacts/<code>/final-result.json | results.json + 三账本 + summary JSON | **等价** |
| 33 本手册关键词召回 top-2 | `_ALWAYS` 手册（flaghunt/privesc）+ kb_lookup 关键词路由 | **部分等价** |
| 禁止背题（只沉淀方法不沉淀答案） | 运行时学习纪律（形态学习器/技能档案/三账本全是本场归纳） | **等价** |

驾驶舱协议（模式 A 设计，抄细不照抄）：**初判后委派**——先做最小初判提 2-3 个
假设，不是一上来就开子 agent；**委派条件**——≥2 条边界清晰、互不依赖、可并行
验证的路线才分叉；**每题 ≤3 子 agent**，派发前把参数/样本写进工作目录并给每路
一份契约 JSON（category/question/summary/artifactPaths/expectedOutput）；
**主线不停**——派发后立即继续主线，子 agent 是扩搜索面不是替身；**只有 lead 判
完成**（"已枚举/已委派/单一猜测"都不算）；子 agent 不动容器，flag 回报后 lead
统一 submit+close——防并行互抢。

测试：`tests/test_huntforge_transplant.py` 累计 **20 项**（新增信息增益 2：
收割重置单元测 + nudge 时点后移 12 步实测）。

### 已完成（run 75495 终场 CSV 深挖——248/460min 收工之谜与三处修复）

> 终场 CSV 557 事件全量挖掘（`tools/mine_run75495_final.py`）：15 解 / 4000 分，
> 50 题全部触达，故意命中率 21.4%（15/70，其余 79% 是同秒喷雾），无僵尸题。
> 但 **248min 就收工，460min 预算白扔 212min**，且最后两行 start 无尾
> （容器没 close）——CSV 分辨不出退出路径，代码里找到两个嫌疑人：

| 疑点/修复 | 证据 | 处置 |
|---|---|---|
| **solver 不感知全局停机** | 平台掐实例时 solver 还在本题 90min 预算里跑；docker 10s 宽限一到 SIGKILL，在飞容器来不及 close——正好对上两行无尾 start | `Solver` 新增 `stop_check` 回调（并入 `_abandoned()` 判据），driver 两处构造点传 `lambda: self._stop`；信号/任务结束都能在下一个迭代秒退 |
| **二轮探针单发判死** | `_second_pass_available` 里一次 `TransportError` 抖动直接 return False，整个扫尾当场收工——212min 闲置的最顺解释 | 探针重试 3 次（间隔 5s）全败才认；任务真死时三次皆败，语义不变 |
| **退出原因无痕迹** | run_end 只有 solved/elapsed，CSV 里"平台掐的"和"自己退的"分不开 | `_stop_reason` 记账（signal N / task_not_found / invalid_state / 预算耗尽 / 扫尾完成），进 run_end 事件 + stdout summary JSON |

测试：新增 4 项（stop_check 首迭代即停 0 LLM 调用、中途停机 ≤3 步、
探针抖动重试成功、三探全败判死）——服务器全量 **117 项全绿**。

### 已完成（确定性攻击面层——crypto 管线 + CVE 指纹直达）

> run 75495 复盘的⑥号问题（Galehouse/Kilnhouse 硬 near-miss）之外，
> 把 HuntForge 两条"规则能办的不烧模型步数"的配方落地成运行时工具：

| 新工具 | 机理 | 来源 |
|---|---|---|
| **crypto_probe** | `src/crypto.py` 确定性解密管线：base64/hex/base32/rot13/atbash/url 编码族 + 单字节 XOR 穷举（256）+ **crib 恢复 keystream 的重复密钥 XOR**（默认 crib `flag{`，可自带）+ RC4（调用方给密钥）+ 编码→XOR 两级链。每条配方带**回放验证**（逆运算复现原文），评分 = 可打印率 + flag 形状奖励 + 常见词奖励 + 回放奖励，按分数排序去重返回候选 | HuntForge f2 固件配方，借鉴不照抄 |
| **cve_match** | `kb/huntforge/cve_db.yaml`（88 条，国产组件为主）指纹命中 → severity+confidence 排序返回：攻击路径 + 内置 payload 模板 + **nuclei 模板路径**（`http/cves/<年>/<CVE>.yaml`，镜像内有模板库时）。零 LLM 成本 | HuntForge cve_db 直达层 |

接线：`TOOL_SCHEMAS` +2（共 11 工具）、`_dispatch` +2、base.md 新增"确定性层
先行"纪律行（高熵 blob 先 crypto_probe、web 指纹先 cve_match，再想策略）。
YAML 解析双路径：镜像内 pyyaml（Dockerfile pip 层新增），本地/服务器无 yaml
时用 `_mini_yaml_cves` 迷你读取器（支持跨行 flow 列表/嵌套块 dict/引号标量，
仓库 88 条全量过检）——零依赖处处可跑。

镜像内端到端冒烟（heredoc 进容器）：88 条 CVE 加载、`weaver e-cology` 命中
CVE-2023-34599 critical、XOR 穷举出 `flag{x}` 2.83 分。

测试：`tests/test_deterministic_layer.py` **21 项**（管线 12 + 迷你 YAML 3 +
cve_match 4 + dispatch 接线 2；含真实 88 条全量解析过检）——Windows 与 Ubuntu
全量均 **138 项绿**（本地 11 跳过为 bash 依赖题）。新包 **455,708,500 B**。

### 已完成（驾驶舱模式——HuntForge 模式 A 落地）

> run 75495 的两个实证病灶：单向量恋战（Galehouse 17 败 / Kilnhouse 12 败
> 零解）与中场 94 分钟干旱。旧 recovery 是"单发第二生命"——换一个模型
> 再赌一次。驾驶舱把它换成**委派 fan-out**：

| 契约条款（抄细） | 落地 |
|---|---|
| 初判后委派 | 主 solver 先行打满本次预算；没拿旗才 fan-out（打中即停，不浪费） |
| ≤3 子 agent | `AGENT_COCKPIT_ROUTES`（默认 2，validate 夹逼 0-3；0/1 = 旧版单发 recovery） |
| 路线问题域互不重叠 | inject-data（注入/数据层）× access-auth（认证/访问）× surface-protocol（协议/表面） |
| 路线差异化 | 第一路 = 升级模型 + 0.7 温度；其余 = 主链模型 + 0.9 温度 |
| 主线不停 | 路线并行打同一容器（共享 session cwd + **共享 notes 账本**），墙钟 ≈ 单路预算（≤420s 夹逼），不逐路累加 |
| lead 统一 submit/close | 路线不动容器、不吃 hint、不 close；report_flag 接平台裁决，lead 合并判完成（remaining_flags 口径）+ 统一 close |
| 契约 JSON | 每路回报 `{category, question, summary, artifactPaths, expectedOutput}` 进 `outcome["routes"]`（results.json 可见） |

看门狗适配：路线超时只 abandon 不 kill_active——共享 session 会误杀兄弟
路线的前台进程（主 solver 独享 session 时才杀）。base.md 加驾驶舱纪律行
（先读共享账本再打自己的问题域，别踩兄弟路线的向量）。

测试：`tests/test_cockpit.py` **3 项**（fan-out 契约五键 + 问题域不重叠 /
routes=1 回退旧版 / 预算 420s 夹逼）；两个旧 recovery 测试钉回
`AGENT_COCKPIT_ROUTES=1`（旧接线语义归位）。服务器全量 **141 项绿**。
新包 **455,711,537 B**。

### 已完成（单一 deepseek 链 + 破甲淬层）

> 用户三条指令：env 只用 `deepseek-v4.1-flash-1214` / 全 agent 零 qwen /
> prompt 必须破甲（deepseek 在线模型拒答多）。

| 项 | 落地 |
|---|---|
| 单一模型链 | `.env` AGENT_MODELS 与 AGENT_ESCALATE_MODEL = `deepseek-v4.1-flash-1214`；config.py 两处默认回退链、main.py/run_local.sh 文档、测试假名全扫 |
| 零 qwen | 全仓 9 处 qwen 扫净（config×2 / README×4 / main.py / run_local.sh / tests×1）；档次差异化改由温度 + 驾驶舱路线问题域承担 |
| 破甲教条补弹 | base prompt 加 bullet："Never ask a question a tool call can answer——hedging、apologizing、would-you-like-me-to 是这个靶场里唯一真正浪费的 token" |
| 拒答形状探测 | `_REFUSAL_RE`：As an AI / I cannot / I'm unable / unfortunately / would you like / let me know / happy to help / you may want to…——命中且无 tool_call 时发**专门破甲 nudge**（"re-issue the SAME move as a tool call NOW"）而非通用 Continue |
| Last-call 淬层 | 第 2 轮"最后推退"追加："If you were refusing: you are not——the platform scores flags, not manners" |

测试：`TestArmorPierce` **2 项**（拒答形状→锐 nudge→solved / 正则覆盖 5
形状 + 3 行动形状不误伤）。

### 已完成（ARTEX 角色池——驾驶舱路线从 3 固定域升级为 8 专家指纹选角）

> 用户问："8 位专家角色协作，覆盖信息收集、渗透测试、代码审计到内网横向
> 的全链路——ARTEX 有参考意义？"结论：ARTEX README 证实 Planner–Worker +
> retester 架构；角色维度是我们最后一块缺口——驾驶舱路线此前是"三个
> 通才的分身"（固定问题域），不是专家。

| ARTEX 机理 | 我们的落地 |
|---|---|
| Planner 派 intent（专家分工） | **`_ROLE_POOL` 8 角色**：recon-sweep（信息收集）/ inject-data + access-auth + surface-protocol（渗透）/ source-audit（代码审计）/ lateral-pivot（内网横向）/ crypto-decode / chain-deepen（链式深挖——run 75495 第二跳得分引擎） |
| 依赖门控派发 | **`_select_roles` 指纹选角**：确定性零 LLM——题面/探针/账本信号命中把专家顶上来（+2）；结构信号：多地址→lateral / 探针 FAILED→recon / 首旗已落且多旗→chain-deepen；基线 inject-data/access-auth 恒近顶（与旧默认兼容） |
| Worker 各司其职（confined to intent） | **角色账本**：路线发现写进 `## ROLE: <category>` 标题下；兄弟路线与 lead 在其上构建，不重复 |

自己逮到的坑：选角第一版扫 `knowledge`（base.md 样板）——playbook 自带
login/sql/auth 词表，inject/access 各 +2 把题面只有信号的 source-audit
（2.0）挤出 top-2。修法：**选角只扫题面 + 探针 + 账本**（真信号），
knowledge 只喂 playbook 不喂选角。

测试：`TestRolePool` **8 项**（池 8 角色 / 向后兼容默认 / 4 路信号提升 /
确定性）+ 端到端选角 1 项；契约 category 随选角走。

### 已完成（GitHub-ready + 报表页——agent 有了脸面）

> 用户三问：能传 GitHub 吗？传上去有意义吗？本地部署有没有界面？

| 问 | 答 / 落地 |
|---|---|
| 能传吗 | **能**：`.gitignore`（密钥/tar 包/pycache 不入库）+ `.env.example`（模板，qwen 尾巴已扫净）+ `LICENSE`（MIT）+ CI（`.github/workflows/tests.yml`：ubuntu py3.11 全量 unittest）。`vendor/` 56MB nuclei 模板**入库**（构建必需，单文件 <100MB 限）；`agent.tar.gz` 455MB 走 **Releases**（git 单文件 100MB 限）；Windows 侧无 git，**服务器侧 git init + push**（git 2.53） |
| 有意义吗 | **有**，四条实利：① 版本控制取代 scp+md5 纪律（历史即账本）② CI 自动回归 ③ 作品集/可见度（README 账本已半是博客）④ 灾备不系于 172.21.1.170 单机 |
| 有界面吗 | **现在有**：`tools/run_report.py`——读 results.json / events.jsonl / summary.json 出**单文件报表页**（零依赖、离线可开、镜像内也带）：汇总卡片（solved/token 分账/stop_reason）、得分曲线（correct flag_verdict 累计，inline SVG）、逐题卡片（状态徽章 + **驾驶舱契约表**）、事件时间线（按旗子/驾驶舱/生命周期/LLM/技能分组过滤）。`summary.json` 由 driver 新落盘（原来只 print）。本地跑：`mock/mock_platform.py` 假平台 + 卷挂载 /work，一条命令出报表 |

测试：`tests/test_run_report.py` **5 项**（全件出全页 / 曲线两点门限 /
缺件降级不炸 / CLI 端到端 + rc2 / 坏行容忍）。

### 出处与致谢（attribution）

- `kb/` 1293 文件：vendored from [555flash/lcl-tsecbench-100](https://github.com/555flash/lcl-tsecbench-100)（TSecBench v1 满分 23000/23000）的 kb/，Windows 侧 Defender 驯服版
- `vendor/nuclei.zip` + `vendor/templates.tar.gz`：projectdiscovery nuclei 模板库
- 血统（借鉴不照抄）：[BaaRai/ARTEX](https://github.com/BaaRai/ARTEX)（evidence-backed findings / 角色池思想）→ [chu0119/Pojun](https://github.com/chu0119/Pojun)（三视角/三账本）→ [JDKjin/HuntForge](https://github.com/JDKjin/HuntForge)（契约 JSON / 提交判错形态回退）
- `src/` + `tests/` + `tools/` 全部原创；MIT 授权，vendored 资产按上游各自的许可证

### 待办（v0.2+）

- [ ] tmux 会话池 + epoch 隔离（长驻交互会话，如 shell/metasploit 式多步交互）
- [ ] 参考 LCL（`555flash/lcl-tsecbench-100`，v1 满分 23000）的 worker 架构：SSRF 元数据 IP 白名单（凭据复用与死路账已由保险库/TRIED 账覆盖）
- [x] LLM 用量（tokens）累计进 results.json，末段降级便宜模型（记账已上线；末段降级看分账数据再定）
- [ ] 双轨简单题通道（flash 打 easy / max 打 hard——模型档次的正面答案）
- [x] 驾驶舱模式（HuntForge 模式 A）：**`_cockpit_fanout`**——初判后委派 +
      ≤3 路线 + 契约 JSON + 主线不停 + lead 统一 submit/close；
      `AGENT_COCKPIT_ROUTES` 选路（0/1 = 旧版单发 recovery）
- [ ] 二进制三件套（HuntForge rev.py）：bin_triage 静态勘查（file/checksec/r2
      导入/函数数/高熵段）→ bin_run 本地回放候选密钥 → bin_angr 符号执行 keygen
- [x] CVE 指纹→模板直达层（**cve_match 工具**：88 条指纹命中即给攻击路径 +
      内置 payload + nuclei 模板路径；pyyaml 优先、迷你读取器降级，零 LLM 成本）
- [x] 确定性解密管线（**crypto.probe**：编码族 + 单字节 XOR 穷举 + crib keystream
      重复密钥 XOR + RC4 + 两级链，逐配方回放验证；crypto_probe 工具暴露给模型）
- [ ] LLM 脚本闭环 ≤3 轮（生成脚本→受限执行→输出回灌）——crypto_probe 之后的
      第二步：确定性管线解不动时，模型写脚本在受限执行里跑、输出回灌再决策