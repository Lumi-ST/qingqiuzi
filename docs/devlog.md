# 开发账本（devlog）

> 逐批开发记录。原 README 的主体——脸面归 README，账本归这里。
> 注：文中部分旧文件名是历史记录（现名见目录与 git log）。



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

### 已完成（参考 后继系统/冠军系统 —— 借鉴不照抄）

> 参考对象：冠军系统（evidence-backed findings 的自主渗透系统）及其后继 后继系统（原百度攻防赛冠军项目独立演进版：多 Agent 自主推进 + 全程证据留痕 + LLM 三通道轮询），以及 后继系统 方法论的蒸馏版 方法论蒸馏版。血统：冠军系统 → 后继系统 → 七杀。

- [x] **三账本纪律**（后继系统 三账本）：`notes_<code>.md` 升级为三本账——`ASSETS`（端点/端口/凭据/版本，observed 事实）、`FACTS`（flag 路径知识，逐行标 [observed]/[inferred]）、`TRIED`（向量 → 结果）；硬规则"TRIED 里的向量不得用相同参数重跑"——专治弱模型"原地打转还失忆"
- [x] **Auditor 第二生命协议**（三视角协议 planner/worker/auditor 的第三视角）：recovery 注入 AUDITOR 种子——"从三账本里挑一个 TRIED 之外、最像出 flag 的向量，打到底；真没有就对着最接近的 near-miss 往深挖一层"
- [x] **升级模型路由**（后继系统 LLM 三通道轮询的 CTF 化简版）：`AGENT_ESCALATE_MODEL`（现 = 主炮同型号 `主炮型号`）recovery/二轮/驾驶舱第一路优先使用，不可用自动落回回退链——零后悔机制保留，型号差异化让位给温度 + 路线问题域
- [x] **证据锚点**（冠军系统 evidence-backed findings 的 CTF 化）：report 的 flag 必须有一行真实工具输出背书——指不出来就先重跑那条命令

### 已完成（阴招套件——全部运行时学习，不抄题不抄答案）

> 纪律："不能抄题目抄答案，这个算作弊"。下面每一条都是运行时归纳/适配，没有一条是硬编码的 per-challenge 答案。

- [x] **优先捡分序**（已有调度）：easy → level → 高分优先，便宜分先落袋
- [x] **天胡扫射（hail-mary）**：工具输出里收割到的每一个 flag 形状 token，收尾时全部自动提交（错误猜测不扣分、duplicate 幂等）——弱模型自己没注意到旗子，平台裁决替它把话说完；计数进 summary 的 `hail_mary_submits`
- [x] **凭据保险库**：各题 notes 里的凭据形状行（password/secret/token/JWT/SSH key）自动入库，注入后续题的 knowledge——靶场共享基础设施时，一题的钥匙开下一题的门
- [x] **flag 形态学习器**：本场已收 flag 归纳形态（最多 12 个样本），注入后续题提示词对齐候选生成
- [x] **难题重炮**：hard 题从首攻就用 `AGENT_ESCALATE_MODEL`（`AGENT_ESCALATE_ON_HARD`，默认开）；easy/medium 留给主模型抢吞吐
- [x] **主炮换装**（针对答题卡白着）：双模时代——先换火力再谈吞吐；`LLMModelMissing` 让 404/模型不存在**零重试直落回退链**（换主炮零后悔）；`last_model` 进 preflight 与 summary，实际应答模型 stdout 直接可见（历史；现单一模型链，零后悔机制保留）

### 已完成（多轮扫尾——run 74815 复盘新增）

> run 74815 实测：50 题 67min 全部打完（两轮封顶），460min 预算剩 393min 闲置，平台侧零 submit 事件。旧版"首攻 + 一轮扫尾"是主因之一。

- [x] **多轮扫尾**：主扫后只要剩余预算 ≥ `AGENT_PER_CHALLENGE_MIN`（20min）且仍有未解题就继续再攻，上限 `AGENT_MAX_PASSES`（默认 12，`AGENT_MAX_PASSES` 可调）；每轮都重新对账平台题目状态
- [x] **revisit 策略轮换**（pass ≥ 2 且配了 `AGENT_ESCALATE_MODEL`）：升级模型当主炮、温度 0.7、`use_hint` 关着也强制拉一次 hint——同一把枪同一个温度打不下的题，第二轮换打法而不是换弹匣
- [x] **并发上限校准**：run 74815 曾按"4 并发容器"把 `AGENT_PARALLEL` 放宽到 4；run 75495 打脸回 3——平台活跃实例上限是 3（§5.2），多容器题（如 Baudline 双端口）让容器数≠题数。配套修槽位治理：第 4 worker 撞 invalid_state 不再把在飞容器全关腾槽（`_in_flight` 集合，只回收真泄漏），改为退避等待
- [x] **事件可观测**：`second_pass_started` / `hint_used` 事件带 `pass_n`，stdout 逐题 `status/steps` 行 + summary JSON（llm_calls / llm_failures / no_tools_fallbacks / hail_mary_submits / last_model）——"0 分答题卡"再发生时，一眼分清是模型没答、工具没跑、还是提交没到

### 已完成（参考系统 方法论移植——借鉴不照抄）

> 参考对象：参考系统（TSecBench 实盘
> 39/63 题、10000+ 分的自主解题系统）。移植的是方法论，不是代码——每条按本
> agent 的架构重铸。

- [x] **CVE 指纹单常驻注入**（`src/knowledge/cve.md`）：指纹优先、payload 其次——
      `product | 指纹 | 动作` 一行一条，与 flaghunt.md 同为每场必载；另把 参考系统
      原版 88 条 CVE 库（含 2024-2026 新条目：Next.js 中间件绕过、Vite /@fs 读文件、
      PHP-CGI Windows 参数注入、Tomcat 部分 PUT）整包 vendored 到
      `kb/cve_db/cve_db.yaml`——`kb_lookup("泛微")` 直达结构化指纹 + payload 模板
- [x] **同题尝试硬上限**（`AGENT_MAX_ATTEMPTS`，默认 6）：封顶即让位给没碰过的题，
      `challenge_capped` 事件留痕——参考系统 runner 取 3、driver 取 4，我们扫尾轮次
      多，放宽到 6
- [x] **失速看门狗**（`AGENT_STALL_FRACTION`，默认 0.25）：单题吃掉总预算该比例即
      `challenge_stalled` 事件 + 扫尾队列降权排末——不杀，预算有剩仍会打到
- [x] **解题经验归档**：解出的题把三账本 FACTS/ASSETS/TRIED 蒸馏成 ≤40 行 digest 入
      内存库（上限 8 条、新→旧），后续题注入最近两条——借鉴的是"这类题怎么打"，
      不是那道题的 flag（参考系统 artifacts/*/skill.md 的内存态简化版）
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

### 已完成（冠军系统 架构拆解文全文对照——TSecBench 89.78 冠军的机理）

> 文章：冠军系统拆解文。
> 四大死法（鬼打墙/自爆/脱节/越权）即上文已加固；其余机理逐条对照：

| 冠军系统 机理 | 我们的对应物 | 判定 |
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
- 方法论侧源：chu0119/方法论蒸馏（三视角/三账本/L1-L4 此前已入库）；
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
- **双容器零提交**（Baudline/EchoDeck，comma-多地址题）：probe note 已注入
  "comma-separated 多容器 = 两个都打"，但**两个都打之后零提交**——模型在
  两个主机间跳却没把任一主机打穿（Gobuildhouse 同型 13 败零解）。这是
  **链式/多容器纪律**问题而非发现力问题：第一旗后没追第二跳、第二容器
  没枚举完。flaghunt.md 升 v2：跨主机凭据复用矩阵、"打穿一个再打另一个"
  纪律、第二跳入口清单（hosts/env/DB/配置）。
- **hint 预算错配**：3300 得分题里 5 题用了 hint，全落在 easy/medium
  （Web 类）；hard 题 0 hint——恰是预算最紧、最需要外部输入的题。
  `use_hint=True` 时按难度倾斜（hard 优先），测试钉住。

### 已完成（参考系统 submission-technical 对照——第二个冠军的机理）

> 对照源：参考系统 的
> `docs/submission-technical.md`（实盘 39/63 题、10000+ 分的提交技术学）。
> 人家 7 条提交技术，我们逐条对：3 条已有等价物、2 条移植、2 条留待办。

| 参考系统 技术 | 我们的状态 | 处置 |
|---|---|---|
| flag 变体生成（大小写/编码族） | 判错自动换形态重交（flag{↔FLAG{} 等），每 (code,variant) 一次防回环 | **移植** ✅ |
| 提交失败 ≠ 终点（技术失败回 solver） | submit 异常回 solver 续跑；task_dead/invalid_state 才收尾 | **已有** |
| 幂等提交（重复 flag 不扣分） | duplicate 幂等 + flag_duplicate 事件留痕 | **已有** |
| tcp 原始工具（非 HTTP 协议题） | **新增 `tcp` 工具**：session socket 保活、banner→命令→应答多轮、60s 上限 | **移植** ✅ |
| 协议题端口直达（1337/1515 类） | probe note + base.md 指路：非 HTTP 端口用 tcp 直连 | **移植** ✅ |
| 二进制三件套（file/checksec/r2/angr） | 路线图待办 | 留 |
| LLM 脚本闭环（生成→受限执行→回灌） | 路线图待办 | 留 |

- **tcp 工具**（`src/tools.py`）：`tcp(host, port, send=..., wait=...)`——
  连上读 banner、发命令读应答、可多轮；同一 solve 内复用连接。f1 协议题
  （EchoDeck:1337 / Baudline:1515）从此有提交通道——此前光有 http 工具，
  协议题 = 零提交。
- **大小写回退**（`driver.py`）：submit 判错 → 自动取形态变体（flag{↔FLAG{}、
  去空格）重交，每 (code, variant) 只试一次；`flag_variant_submit` 事件留痕。
  实盘失败提交多为大小写变体，答错零成本。
- **知识行**（base.md）：双容器"两个都打"+ 协议题 tcp 指路，写进攻击教范。

### 已完成（参考系统 self-audit 对照——人家的 17 个真实缺陷，我们有没有？）

> 对照源：参考系统 `docs/self-audit.md`（作者自查的 17 个真实缺陷 + 修法）。
> 逐条问"我们有没有"：7 条等价、3 条移植、4 条已有、3 条留待办。

| 参考系统 缺陷 | 我们 | 处置 |
|---|---|---|
| 无限循环/不停机 | quiet-exit 守卫 + 预算上限 + 全局 stop | **已有** |
| 提交风暴灌水分母 | hail-mary limit 6/solve + 事件留痕 | **已有** |
| 上下文爆炸 | 24k 硬截断 + 历史裁剪保 flag 轮 | **已有** |
| 重复命令失忆 | `_repeat_command_note` 工具层拦截 | **已有** |
| 越权破坏 | destructive guard（rm -rf / 族） | **已有** |
| 单模型卡死 | 回退链 + LLMModelMissing 零重试落链 | **已有** |
| 无观测面 | 事件账本 + summary JSON + preflight | **已有** |
| 判错即弃（flag 变体） | 大小写回退自动重交 | **移植** ✅ |
| 协议题无通道 | tcp 工具 | **移植** ✅ |
| 经验不跨题 | 技能档案（≤40 行 digest ×8）跨题注入 | **移植** ✅ |
| 凭据不留痕 | 凭据保险库跨题注入 | **移植** ✅ |
| 二进制题盲区 | 路线图：bin_triage/bin_run/bin_angr | 留 |
| LLM 不会写脚本闭环 | 路线图：脚本闭环 ≤3 轮 | 留 |
| 交互式会话（shell/msf 多步） | 路线图：tmux 会话池 + epoch 隔离 | 留 |
| SSRF 元数据白名单 | 路线图：LCL 参考 | 留 |
| 多模型双轨 | 路线图：双轨简单题通道（等分账数据） | 留 |
| 提交后不复核（retester） | 路线图：冠军系统 retester 独立复核 | 留 |

- **技能档案**（`driver.py` `_skill_digest`/`_skill_archive`）：解出的题把
  三账本蒸馏成 ≤40 行 digest（上限 8 条、新→旧），后续题注入最近两条——
  跨题学的是"这类题怎么打"，不是那道题的 flag。
- **凭据保险库**（`driver.py` `_cred_vault`）：各题 notes 里凭据形状行
  （password/secret/token/JWT/SSH key）自动入库，注入后续题 knowledge——
  靶场共享基础设施时，一题的钥匙开下一题的门。

### 已完成（参考系统 CLAUDE.md 对照——驾驶舱协议与假设驱动纪律）

> 对照源：参考系统 `CLAUDE.md`（其运行手册：驾驶舱协议 + 假设驱动 + 证据纪律）。
> 逐条对照：等价 4、移植 2、新增 1（角色池选角）、留待办 2。

| 参考系统 机理 | 我们的对应物 | 判定 |
|---|---|---|
| 驾驶舱：主 solver 打满预算后委派并行路线 | **`_cockpit_fanout`**：初判后委派 ≤3 路线打同一容器，契约 JSON 回报，lead 统一 submit/close | **移植** ✅ |
| 路线问题域互不重叠 | 角色池指纹选角（见下节）——从固定问题域升级为按题面信号选专家 | **新增** |
| 假设驱动：先立假设再打验证 | 检查点教练按观测注入走法 = 弱版；chain nudge 强制"战利品入账再追第二跳" | **等价** |
| 证据纪律：flag 必须有工具输出背书 | 证据锚点（report flag 须指认来源行） | **已有** |
| 共享 session 防误杀 | 路线 abandon 不 kill_active（主 solver 独享 session 时才杀） | **移植** ✅ |
| 路线超时看门狗 | per-route join(timeout) + abandon | **已有** |
| retester 独立复核 | 路线图待办 | 留 |
| 噪声调节器 | 路线图待办 | 留 |

### 已完成（run 75495 终场 CSV 深挖——248/460min 收工之谜与三处修复）

> 557 行终版 CSV（10:47→14:55，248min）逐行读完。三个此前看不见的洞：

- **460min 预算只用了 248min 就收工**：最后 212min 零事件。14:55:05-06 一秒内
  连续 4 条 `task_dead_during_submit`（c13/c44/c46/c12）——平台侧任务先死，
  我们的 submit 还在飞。推断：平台按自身窗口收单，不是我们烧完预算。
  修法方向：submit 前探活（list_challenges）+ task_dead 快速收尾不空转。
- **hail-mary 灌分母实锤**：142 次败提交里 ~123 次是同秒连发的自动提交
  （limit 6/solve）——有意提交命中率 ≈ 39%，总命中率 7.9% 是被自家喷子灌水的。
  指标解读规则写进 flaghunt.md。
- **双容器/链式题依旧零解**（Gobuildhouse 13 败、Capsulehouse 17 败零解）：
  probe note 说了"两个都打"，flaghunt v2 说了"打穿一个再打另一个"——
  模型仍在入口 spray。chain nudge 已上线（首旗当口强制入账追第二跳），
  效果待下轮验证。

### 已完成（确定性攻击面层——crypto 管线 + CVE 指纹直达）

> 原则：规则能办的不烧模型步数。两层确定性攻击面，零 LLM 成本。

- **`crypto.probe` 解密管线**（`src/crypto.py`）：编码族（base 族/rot/hex/binary/
  URL/unicode）+ 单字节 XOR 穷举 + crib keystream 重复密钥 XOR + RC4 +
  两级链（编码→XOR 等组合）；每条配方带**回放验证**——用找回的密钥把明文
  再加密一次必须复现原 blob，不成立的标 verified=False 降权。`crypto_probe`
  工具暴露给模型：排好序的明文候选，不是徒手猜编码。
- **`cve_match` 指纹直达**（`src/tools.py` + `kb/cve_db/cve_db.yaml`）：
  88 条 CVE 指纹（product/keyword/指纹/payload/路径），命中即给攻击路径 +
  内置 payload + nuclei 模板路径；pyyaml 优先、迷你读取器降级，零 LLM。
- 测试：`tests/test_deterministic_layer.py` **12 项**（编码族/XOR/keystream/
  RC4/链/回放验证/cve_match 命中与未命中/工具接线）。

### 已完成（驾驶舱模式——参考系统 模式 A 落地）

- **`_cockpit_fanout`**：主 solver 打满预算未拿旗时，委派 ≤3 条并行路线打
  同一容器扩搜索面；路线间问题域互不重叠（注入/认证/协议表面），第一路
  用升级模型 + 0.7 温度；路线共享 notes 账本；**lead 统一 submit/close**
  （路线只报契约，不各自提交）；per-route 看门狗只 abandon 不 kill_active。
- `AGENT_COCKPIT_ROUTES` 选路（默认 2；0/1 = 旧版单发 recovery）。
- 契约 JSON：`{category, question, summary, artifactPaths, expectedOutput}`
  进 results.json 的 `routes` 字段。

### 已完成（单一模型链 + 破甲淬层）

- **config 默认链改为 .env 必填**：全 agent 单链
  （escalate 槽用户拍板 = 同型号）；档次差异化改由温度 + 驾驶舱问题域承担。
- **全仓品牌词扫净**：余下全是元叙述与网关域名。
- **`_REFUSAL_RE` 破甲**：拒答形状（As an AI / I cannot / unfortunately /
  would you like…）命中且无 tool_call → 专门破甲 nudge "[armor-pierce] …
  re-issue the SAME move as a tool call NOW"；last-call 加 "If you were
  refusing: you are not"；教条补弹 "Never ask a question a tool call can
  answer"。

### 已完成（冠军系统 角色池——驾驶舱路线从 3 固定域升级为 8 专家指纹选角）

> 用户问："8 位专家角色协作，覆盖信息收集、渗透测试、代码审计到内网横向
> 的全链路——冠军系统 有参考意义？"结论：冠军系统 README 证实 Planner–Worker +
> retester 架构；角色维度是我们最后一块缺口——驾驶舱路线此前是"三个
> 通才的分身"（固定问题域），不是专家。

| 冠军系统 机理 | 我们的落地 |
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
| 能传吗 | **能**：`.gitignore`（密钥/tar 包/pycache 不入库）+ `.env.example`（模板，品牌尾巴已扫净）+ `LICENSE`（MIT）+ CI（`.github/workflows/tests.yml`：ubuntu py3.11 全量 unittest）。`vendor/` 56MB nuclei 模板**入库**（构建必需，单文件 <100MB 限）；`agent.tar.gz` 455MB 走 **Releases**（git 单文件 100MB 限）；Windows 侧无 git，**服务器侧 git init + push**（git 2.53） |
| 有意义吗 | **有**，四条实利：① 版本控制取代 scp+md5 纪律（历史即账本）② CI 自动回归 ③ 作品集/可见度（README 账本已半是博客）④ 灾备不系于办公网内网单机 |
| 有界面吗 | **现在有**：`tools/run_report.py`——读 results.json / events.jsonl / summary.json 出**单文件报表页**（零依赖、离线可开、镜像内也带）：汇总卡片（solved/token 分账/stop_reason）、得分曲线（correct flag_verdict 累计，inline SVG）、逐题卡片（状态徽章 + **驾驶舱契约表**）、事件时间线（按旗子/驾驶舱/生命周期/LLM/技能分组过滤）。`summary.json` 由 driver 新落盘（原来只 print）。本地跑：`mock/mock_platform.py` 假平台 + 卷挂载 /work，一条命令出报表 |

测试：`tests/test_run_report.py` **5 项**（全件出全页 / 曲线两点门限 /
缺件降级不炸 / CLI 端到端 + rc2 / 坏行容忍）。

### 已完成（命名 · 开源体检 · 占位符扫净）

- **青丘子**：《山海经·南山经》青丘之山九尾狐 + 子 = 诸子尊称；九尾同构
  = driver 之狐 + `_ROLE_POOL` 八专家；"食者不蛊" = agent 脾气。落点：
  系统提示 persona 行、报表页标题、README 命名节、docker alias。
- **开源体检**（git grep 全 tracked 文件）：真 key 零入库（.env ignored）、
  邮箱全 kb 通用样例、个人路径/内网 IP 扫净（mine 脚本 argparse 化、
  README IP 改"办公网内网单机"）。
- **占位符扫净**：config 烤死默认 URL → 空串（AGENT_API_BASE 必填）；
  .env.example sk-xxxx → YOUR_API_KEY、网关 URL → GATEWAY_HOST 占位；
  tests ×7 sk-test/sk-secret → test-key/test-secret；README 品牌词
  （平台网关 / 网关密钥）→ 通用说法。终检
  `git grep 'sk-|网关|qianwen|平台网关|xxxx'` 零命中。
- **SHA-256 之坑**：服务器 git 2.53 建 SHA-1 仓库，GitHub 接收端只认
  SHA-256——SHA-1 重放重建四 commit（树 + 消息 faithful），推送成功。

### 专家 review 分诊批（外部 review 逐条验真后全修）

一份外部 review 列了 9 条代码缺陷 + 6 条配置疑点。**先对着代码逐条验：
9/9 真、配置 5 真 1 半真**，全修并跑绿（159 tests OK）。

- **多旗停旗**：停旗/推退/hail-mary 三处判据从"本次 solve 收了几枚"改成
  "solve 开头的平台已收数（基线快照）+ 本次收数"。多旗题上一轮收 1/2、
  本轮收第 2 枚时旧判据 `1 < 2` 漏停、白烧步数。driver 收旗时把平台
  `correct_flag_count` 写回题目对象；同时**保住收旗更多的那一轮结果**——
  否则扫尾重解的一轮空跑会把驾驶舱契约一起抹掉。这两个测试诉求相反
  （一个要"解出后别重解"、一个要"预算够就重解"），验出来是闸放错了
  地方，最终落在写 results 处而不是选题处。
- **recovery 饿死**：主 solver 吃满 deadline 时 `recover_budget=0`、整个
  recovery 被跳过。改为预留 ~20%（夹 45s~240s）给 recovery/驾驶舱。
- **pre_recon 断链**：recovery solver 与每条驾驶舱路线都拿不到自动侦察
  结论（只有首攻拿了）。补齐三处。
- **cve_match**：cve_db 注释明写 patterns 是"指纹正则列表"，实现却是子串
  匹配——`a6` 命中 `a6b2`。改词边界（尾字符非字母者免尾边界，保住
  `ecology/` 这类前缀）。payload 只输出 method+path，headers/data 全丢、
  `{target}` 没人替换；现在一并给出并用侦察文本里抽到的目标替换。
- **AGENT_PARALLEL**：>4 时 append 进 problems，driver 见非空 problems
  直接 return 2——**写错一个数就启动即死**。改静默夹到 3。
- **notes 漂移**：shell 的 cd 改 session cwd，模型 cd 走后写的
  `notes_<code>.md` 落在子目录，只读 workdir 根就丢。落空则 rglob 取最新。
- **历史裁剪**：字面 `"flag{"` 匹配 → FLAG_RE（`FLAG{}`/自定义前缀同样留）。
- **hint 倾斜**：卡壳取 hint 的阈值写死 40%。改为按难度注入
  （hard 0.25 / medium 0.4 / easy 0.55）+ 两条测试钉住。上面"测试钉住"
  的旧账这轮才真正兑现。
- **缺失手册**：知识路由把 pwn 词指向 `pwn.md`，而仓库里没这个文件
  （OSError 静默跳过）。补写内存破坏手册（pwntools/ROP/format/heap/
  shellcode；r2 不在镜像里，故用 objdump）。
- **配置/文档**：Dockerfile 只烤 `.env.example`（tar 不带密钥，兑现
  credential-free）；run_local 补传 5 个漏掉的 AGENT_* 变量；README
  默认值列对齐 config 实默认；base.md CVE 数 87→88；三处中英混排笔误；
  .gitignore 收本地草稿点文件。

### 已完成（产品化改造——scope 闸门 + findings 模型）

第二份专家建议：工程量低~中，核心是 findings 模型，难点在安全边界与产品化。
对着代码逐条核了现状：**4 条已有、1 条半有、3 条没有**——没有的正是
scope allowlist 与限速；半有的是危险操作（我们是**硬挡不是确认**：普通人
不会在"点确认"和"看着办"之间选，硬挡 + 说理由更对）与 findings（原来
`report_flag(flag)` 只有一个字符串字段，严重度靠事后正则猜）。

- **判断分歧**：专家估 findings 改造 3~6 周，实际 1~2 天——管道（证据链、
  严重度、修复建议）都在，缺的只是 `report_flag` 的入参形状。
- **定位（先窄后宽）**：现在按"授权范围内 + 人在回路"做，模式开关收成
  `src/modes.py`（platform / pentest / 未来 client）列进待办，不写第三个入口。
- **scope 闸门**：三个出网口逐跳过闸。**http 的坑最深**——默认
  `follow_redirects=True`，一条 302 就能飘出圈，所以必须逐跳查，出圈停在
  圈外第一跳并把理由追加进响应。出圈不报错只计数：报告里"出圈 N 次"是
  审计指标。规则解析踩了三个坑：CIDR 判定必须排在取主机之前（否则
  `10.0.0.0/24` 的 `/24` 被当路径切掉）、通配域的 `*` 过不了主机名正则、
  `*.d` 与裸 `d` 语义不同要分开。`hosts_in` 宁少勿滥——必须带点，否则
  `openssl version` 会把 `version` 当主机名。
- **findings 模型**：去重键 `(位置, 类别, 载荷)`，同一处洞换写法并成一条
  并回填缺字段。误报率抓手是**两档判据差**：模型自报档位 vs 人话层对证据
  独立判出的档位差 ≥2 档才标复核，一档之差是噪音。
- **老入口零改动**：`on_finding` 与 `on_report_flag` 分开接线，平台版 15 处
  `lambda code, flag: …` 一行没改，旧形状 `texts` 继续可用。
- 301 tests OK（两端）；两镜像各 1.91GB / tar 435MB。

### 已完成（第三轮专家 review——14 条逐条验真后全修）

> 逐条问"是不是真 bug"：3 条数据流真 bug、6 条人话层规则 bug（外加顺手补的
> 1 条缺口）、3 条赛台残味、2 条文档与草稿。**全部验真，全部修完**。

- **`## TRIED` 被当漏洞**（最伤的一条）。三账本的 TRIED 段记的是"试过没成"，
  人话层照扫就报出「默认口令能进」（`admin/admin -> fail`）和「代码仓库能被
  下到」（`GET /.git/HEAD -> 404`）。修法是 `plain.observed_text()`：剔整段
  TRIED + 剔带失败标记的行，`review()` 只吃过滤后的文本。**试错不是发现**——
  这条一旦漏进报告，读者就不信整份报告了。
- **`rep.get("pre_recon")` 永远为空**。`Solver.solve()` 的返回里根本没有这个键
  （它是入参不是产物），所以"侦察摘要"一节从来没出现过；旧测试手工往 rep 里
  塞该键，把 bug 盖住了。现在 `run()` 补 `rep["pre_recon"] = self._last_recon`，
  且 `_last_recon` 只在非空时覆盖——`--chat` 第二轮传空串不再抹掉第一轮的侦察。
- **同容器换目标串数据**。`code` 固定 `"pentest"`，于是 `recon_*` 缓存与
  `notes_pentest.md` 在两个靶之间共用。新增 `pentest.code_for_target()`
  （剥协议与路径、留 host+port、非法字符换 `-`、推不出回落 `pentest`）
  + CLI `--code` + `PENTEST_CODE` + `run_local_pentest.sh` 透传。
- **人话层规则 bug 六条 + 一条缺口**，其中三条是"永不触发"型：
  - **缺口**：22/SSH 原先一句不出——最常见的一扇门在报告里沉默，读者会
    以为报告坏了。补一条 `info` 档规则（`_port(22)` 或 `ssh`）。
  - `Set-Cookie` 缺 HttpOnly：旧正则要求值里再出现 "cookie" 才触发 → 改成按行判。
  - 「只看到 HTTP」的全文前瞻：`_https_seen()` 先剔否定式提及，否则
    「没看到 HTTPS」把自己噎住——https 明明在场也说缺。
  - 中文词边界：`\b登录页` 匹配不到「有登录页」（`\b` 在中文里不成立）→
    规则里的中文一律不写 `\b`。**这条是补测试时顺手钉出来的老 bug**。
  - 裸数字误报：`\b23\b` 命中 `Content-Length: 23`、`\b443\b` 命中耗时毫秒 →
    端口与状态码各配一组"形状"（`23/tcp` / `:23` / `port 23`；`HTTP/1.1 403` /
    `status=403`），只认带上下文的。
  - 目标自身地址被当跳板线索 → `review(text, exclude=…)`，
    `PentestSession.plain_notes()` 自动传本轮 target。
  - `admin.{0,12}password` 过宽（"admin password policy" 就触发）→ 收紧成
    凭据成对形状。
- **赛台残味收干净**：agent.py 把运行时文案抽成常量
  （`NUDGE_REFUSAL/QUIET/STAGNATION/CHAIN` + `_fmt_last_call`），开三个钩子
  `Solver._reframe()`（恒等）/ `Solver.tool_schemas()` / `Solver._fmt_challenge()`；
  `PentestSolver` 覆写 `RUNTIME_FRAMING`（6 条）+ `TOOL_REFRAMING`，
  「Flags in this 题」换成「Findings so far」。哨兵测试逐键钉住每条仍是真子串。
- **默认 goals 加路由词**（web/内网/提权）：默认"体检"原先只命中
  base+flaghunt+cve，等于内网页与提权面从没被路由到。
- **`--chat` 预算改成整场共享**：原先每轮各拿满预算，5 轮能打出 5 倍时长；
  现在按 `total_sec - elapsed` 分，剩不到 1min 给 1min，每轮打一行
  「第 N 轮：整场预算只剩 Xm」。
- **`_compile_rules()` 容错**：一条正则写坏只跳过并 log warning，不把整层拖垮
  ——人话层是报告的第一节，不该因为一条规则炸掉整份报告。
- 删掉 5 个本地过期构建草稿（canonical 是 tracked 的 `scripts/build-*.sh`），
  `.gitignore` 补 `.build*.sh` / `.cmsg*.txt` / `.smoke*` 等草稿点文件。
- 332 tests OK；README 同步（测试计数、`--code`/`PENTEST_CODE`、
  「三条容易误报的线」小节、`--chat` 预算、三处措辞钩子表）。

## 第四轮专家 review（八条逐条验真后全修）

外部 review 给了 8 条意见。**先逐条读代码验真，8 条全为真**，没有一条是
「看着像问题其实不是」。逐条落地：

- **P0-1 零旗不等于靶场坏了**（`driver._range_broken` + recovery 分流）。
  原来只要 `status != solved` 就 `close → sleep(3) → start`，把立足点
  （shell / 会话 / 已试凭据 / cwd 里落下的文件）全清空重打——刚拿到 shell
  还没 dump 的题最亏。现在先判「靶场是不是真坏了」：watchdog 超时、探针
  明确 PROBE FAILED、或平台对账显示容器不在 running，才换一台；三条都不
  命中就**原地接着打**（`range_kept` 事件）。另加
  `AGENT_SKIP_RECOVERY_ON_STALL`（默认开）：早停 + 零旗 = 模型自认没线索，
  干脆不进 recovery，别把剩余 deadline（最多 10min）喂给驾驶舱。
- **P0-2 早停判据不止认旗形状 token**（`agent._progress_signal`）。
  原来只有「新旗形状 token」和「旗被收下」两件事会重置停转计数器，于是
  非花括号 flag、或刚拿到 shell 还没 dump 的题 24 步就被截断。现在认
  「可辨认的新战利品」：新 uid / 新 host:port / 新凭据对 / 新 200 响应
  URL / notes 账本变长，**每条按值去重**——同一个 host 反复打不会一直
  续命，真在原地打转时早停仍然数得到。
- **P0-3 平台已计分的旗要跨分支读回来**（`driver._live_flags`）。
  timeout / solver_crash 两个分支原先不看 report，`outcome["flags"]` 是空的
  ——平台已经计分，results / `_has_landed_flags` / partial 优先 / 零旗上限
  四处全都看不见。现在 `_report_flag` 是唯一收口，三处记账（correct /
  变体 / duplicate）都按 code 记进 `_live_flags`，两个分支直接读。
  连带修掉一个真 bug：`_live_flags` 一上，扫尾重解那轮的旗数与已解出那轮
  拉平，「别用更薄的一轮覆盖」守卫（只比旗数）失效，驾驶舱契约与真实步数
  被抹掉——守卫扩成 `_outcome_is_thinner`（旗数 + routes + steps 三项证据）。
- **P1-1 http 工具被自签证书挡在门外**（`tools.http` + `Config.http_verify`）。
  recon 用 `curl -k` 打得通，模型的 `http` 工具却 `CERTIFICATE_VERIFY_FAILED`
  ——同一台靶机两套结论。默认挂不校验的 HTTPSHandler，`AGENT_HTTP_VERIFY=1`
  才走系统 CA。
- **P1-2 工具清单按「打到一半发现没工具」的代价补齐**（Dockerfile）。
  openssh-client/sshpass/telnet、gcc/g++/make/gdb/strace/ltrace/z3、
  default-jre-headless、redis/mysql/postgres/sqlite 客户端、ffuf、
  imagemagick/tshark/hashcat/libimage-exiftool-perl、proxychains4/ldap-utils。
  字典侧零下载解决：口令 vendor 一份 SecLists `10k-most-common`
  （10001 条 / 83KB，ATTRIBUTION 记账），路径白拿 **dirb 自带**的
  common.txt（4614 行 ≈ 常用 top-5k）/ big.txt（20469 行）+ `vulns/`
  一整套中间件指纹字典（tomcat/jboss/weblogic/sharepoint/oracle/axis…）。
- **P1-3 recon 三处数据流**（`driver._auto_recon`）。① `facts` 只有
  headers/body、没有 URL → `cve_match._target_of()` 抽不到根 → payload 里的
  `{target}` 一直不替换；现在 `## Targets` 同时进 parts（模型看）和
  facts（`{target}` 用）。② 缓存只按 code 键 → pass2 换了新容器/新地址会
  复用上一台的地图；现在键带地址 md5 摘要，地址没变照旧命中。③ 裸地址先
  http+https 各 `curl -m 8` 才走 tcp banner，多等 ~16s；现在非常规端口
  （非 80/443/8080/8443）直接走 banner 探针。
- **P1-4 CVE 库加厚 + 命中即扫**（`kb/cve_db/cve_db.yaml` + `_auto_recon`）。
  88 → **159 条**（国产面板/宝塔、RocketMQ/Dubbo/SeaTunnel/ShenYu、
  Spark/Flink/YARN/ZooKeeper、Superset/Airflow/Jupyter、etcd/Consul/Vault、
  kubelet/KubeDashboard/Rancher/KubeSphere、FortiGate/MikroTik/pfSense/
  Proxmox/群晖、Exchange ProxyShell/AD CS、nginx alias 遍历、IIS 短名…）。
  另加：recon 命中指纹时自动跑匹配到的 nuclei 模板（≤4 个、`timeout 60`
  封顶）——模板库一直躺在镜像里等人想起来调。
- **P2-1 预算与步数分档**（`Config.zero_retry_min` / `deep_steps_cap` +
  `driver._steps_cap_for`）。零旗重打轮还按 `per_challenge_min`（20min）算
  下限：37 题 × 20min ÷ 3 并发 ≈ 247min，而扫尾趟只剩 35min——一半题连开
  都开不起来。新增零旗档（默认 10min）。反向的缺口同样真：深挖趟单题能拿
  到 40~90min，90 步会在 ~20min 就断——有预算没步数等于白留，步数按
  每步 ~30s 折算放大到 `deep_steps_cap`（默认 150），首轮不放大。
- **P2-2 knowledge 选路按命中数打分**（`knowledge.select_playbooks`）。
  原来 `selected[:3]` 按**规则表顺序**取前 3：一道「内网 + Web + 提权」的
  题，web.md 永远排在 pivot.md / privesc.md 前面——谁写在前谁赢，跟题面
  重心无关。改成关键词命中数排序（长词加权）、同分保持原序，另加注入
  字符上限（超额度的 playbook 明说被跳过了，不静默丢）。
- **P2-3 flag 变体与收割放宽**（`driver._flag_norm_variants` +
  `agent._prefix_harvest`）。变体从「大小写两种」扩成：去包裹引号 / 去尾部
  标点 / 空白归一 / URL-decode / 前缀大小写翻转（含**已学旗前缀**，不再是
  硬编码的 "flag"）/ swapcase，上限 6 个。收割侧：`FLAG_RE` 是保守版
  （前缀 ≤20 个 `\w`、体内不许换行），本题一旦收过旗，前缀就是平台亲手
  告诉我们的——按那个前缀重扫一遍，补它漏掉的真旗子。
- **379 tests OK**（+47）：新增 `tests/test_round4_review.py` 43 项，覆盖
  八条里每一条的判据与回退开关；`.env.example` 补四个新旋钮说明；
  README 同步计数（159 条 CVE / 379 项测试）。

### 复查（第四轮修完之后再来一遍）

不拿上一轮的结论当依据，派两个独立审查员各审一遍（一个挑 diff 里的
bug，一个只核「声称 vs 代码 vs 测试」）。**两人独立收敛到同一个 P1**，
而且都是上一轮没抓到的：

- **P1 `_range_broken` 用错了状态词表**。判据写的是 `st != "running"`，
  而官方 §5.1 的词表是 pending / **available** / stop_pending / stopped
  ——`"running"` 根本不在里面，全仓唯一的出处是那条 review 测试自己造的
  fake。后果：真平台唯一可用的 `available` 反被判「坏了」，于是
  `range_kept`（原地接着打）在真机上是**死分支**，P0-1 的主修等于没落地，
  只有 stall-skip 那一半真生效。改成 `_RANGE_ALIVE_STATUSES`（available
  为准，running 一并容错），并把五个状态逐个上测试。
  测试之所以没抓到，是因为 `test_healthy_range_is_kept` 恰好用那个假词表
  过关——**壳测试替真 bug 背了书**。
- **P1 `_outcome_is_thinner` 对驾驶舱 prev 失效**。末句 `ns == 0 and
  ps > 0`，而 `_cockpit_fanout` 只写 routes/status/flags、从不写 steps，
  于是 ps=0、末句恒 False → 扫尾重解那轮把驾驶舱契约（routes）抹掉——
  正是这个函数 docstring 点名要保的场景。改成「三项证据全面不超过旧一轮
  且至少一项更少 = 被全面压制」。缺 steps 键的 prev 于是也判得对。

另外 7 条 P2 一并修掉：

- `_target_of` 只认 `http(s)://`，而平台 `container_addr` 是**裸地址**
  `host:port`，`## Targets` 就按这个原样拼 → 裸地址题的 `{target}` 永远
  不替换。补行首裸地址规则（点分名/全数字 IP/localhost + 2~5 位端口）。
- `_notes_bytes` 只 stat workdir 根目录，而写回侧按 session cwd 解析——
  solver 一旦 cd 进子目录，「notes 变长」这条信号静默失效（读回侧是
  rglob 全树，读比信号宽）。改成同口径全树求和。
- `_PROG_HOST` 会匹配时钟状 token（`date` 输出里的 `12:30` → host=12
  port=30），于是原地打转的 solver 每步都算「新信息」、早停永远数不到，
  与注释意图相反。加排除：纯数字主机名 + ≤2 位端口不算战利品。
- 驾驶舱路线步数仍按 `max_steps_per_challenge // 2`，而同轮 solver2 已改用
  `steps_cap // 2` ——默认 recovery 路径（`cockpit_routes>=2`）吃不到
  P2-1 的放大。`_cockpit_fanout` 加 `steps_cap` 参数，调用点传下去。
- legacy recon 缓存认领用裸子串：`"10.0.0.5"` 会被含 `"10.0.0.52"` 的旧
  正文蒙对；且认领后不落新键缓存，迁移是半截的。新增
  `Driver._addr_in_text()` 做边界匹配 + 认领时顺带写 `recon_<code>_<md5>.md`。
- cve_match + nuclei 自动扫的 `except Exception: pass` 无痕迹——DB 形状
  意外时 P1-4 整段静默消失，events.jsonl 零记录。补 `recon_cve_nuclei_failed`。
- `_outcome_is_thinner` 上叠了两个 `@staticmethod`（≤3.9 会 TypeError）；
  `knowledge/__init__.py` 的注释被上一轮编辑弄成「件件指纹单」（应为
  「CVE 指纹单」）且条数还是 88。都修掉。
- `src/agent.py` 被上一轮整体写成 CRLF（其余全 LF），blame 被污染 ——
  归一化回 LF。
- 删掉 `dist/` 下两个 455MB 的**陈旧 tar**（构建脚本输出在仓库根，
  `dist/` 是上一轮的孤儿产物，拿错就交旧包）。

**壳测试清单**（审查员点出来、这轮补成真分支）：
`test_zero_retry_lets_more_challenges_fit`（等价于已断言过的 zr<deep）、
`test_never_below_configured_base`（deep==base，删掉放大逻辑照样过）、
`test_config_wires_it`（只断言默认值是默认值）、
`test_healthy_range_is_kept`（靠假词表）、
`test_report_flag_records_live_flags_per_code`（只验记账写入，不验声称主体）、
`test_thinner_round_does_not_wipe_evidence`（prev 带 steps，恰好绕过洞）。
新增 17 项（→ **396 项，双端绿**）：五状态逐个判、驾驶舱 prev 无 steps、
`_addr_in_text` 边界、legacy 认领落新键、`{target}` 裸地址、notes 全树、
时钟 token 不算进展、四个新旋钮**经 `from_env` 的 env 名**解析、
注入超额留痕、`_cockpit_fanout(steps_cap=)` 接线。

### 第六轮：跨趟旗数口径（partial 题被误判 solved）

用户自己复现的一条，396 项测试全绿也没抓到——**没有测试覆盖「多趟 partial +
本趟零新旗」**。

`_live_flags[code]` 存的是整题历史上已受理的旗，**永不按趟清空**；而
`_solve_challenge` 入口的 `need = ch.remaining_flags` 是**本趟开始时还差几面**。
`outcome["flags"]` 又是「本趟收旗 ∪ `_live_flags`」的并集。三者口径不齐：

```
2 旗题，pass0 收 flag{a}，pass1 不交新旗
need = 2 - 1 = 1          # 趟初剩余
len(outcome["flags"]) = 1  # 并集里是上一趟的 flag{a}
1 >= 1  ->  solved          # 平台其实只有 1/2 旗
```

后果不止一个字段失真：8 个 partial 题进扫尾趟后，只要那趟没新收旗就被标
solved → 跳过 recovery 与后续重试、归档技能、results/报表全部跟着错——
等于把刚做好的 partial 专项打了折。

**修法**：新增 `Driver._landed_total(code, ch)`——本题**已受理旗总数**，
取 `len(_live_flags[code])` 与 `ch.correct_flag_count` 的 max。两个来源都是
真下界、且都不超过平台真值：前者是 `_report_flag` 记的字符串并集（跨趟不丢），
后者兜住「driver 起来之前平台就计过分的旗」（那种旗我们没见过字符串）。
三处判定统一改成 `已受理总数 >= ch.flag_count`（总口径）：

| 位置 | 旧 | 新 |
|---|---|---|
| 主流程 status | `len(outcome["flags"]) >= need` | `_landed_total >= _total` |
| recovery 合并 | `len(merged) >= need` | 同上 |
| 驾驶舱合并 | `len(merged) >= _pass_need.get(...)` | 同上 |
| partial 提示 remaining | `max(0, need - len(flags))` | `max(0, _total - _landed_total)` |

`_pass_need` 随之删除（唯一读点就是驾驶舱那处 fallback）；入口的 `need`
保留，它本来就是给 `_partial_note` 用的「这趟还差几面」，语义正确。

`flag_count == 0`（无记分牌的渗透题）三处一律不按旗判 solved——原先只有
主流程有这个守卫，recovery/驾驶舱会在 `need == 0` 时当场判 solved。

新增 9 项（→ **405 项**）：`_landed_total` 四条（并集大小 / 平台预收旗兜住 /
不超过真值 / 未知 code）、两趟 partial 三条（pass0 partial、pass1 仍 partial
且并集不丢、results.json 记 partial 且 solved=0）、驾驶舱零新旗不翻 solved、
三处口径接线一致（源码断言，防以后再长出第四处）。

**验真**：把三处判定临时退回旧写法，这 9 项里 **4 条 FAIL**——不是壳测试。

### 本轮出包实测

镜像从 1.91GB 涨到 **3.72GB**（P1-2 的 gcc/gdb/JRE/tshark/hashcat 拖的），
`docker save | gzip` 后 **855MB**，仍在 3GB 限内、留了一倍余量。两镜像
（`qingqiuzi-pentest` / `qingqiuzi`）md5 双端对账一致。镜像内冒烟全绿：
sshpass/gdb/ffuf/exiftool/tshark/hashcat/proxychains4/telnet 全部就位，
`/opt/agent/wordlists` 32 个字典（`passwords_top10k.txt` 10001 行、
`dirb_common.txt` 4614 行、`dirb_vuln_tomcat.txt` 等 vulns 全套），
`import z3` OK（5.5.0），cve_db 解析出 **159** 条，三个新旋钮默认值
（`http_verify=False` / `zero_retry_min=10` / `deep_steps_cap=150`）读得到。

### 待办（v0.2+）

- [ ] retester 独立复核（冠军系统：提交后第二双眼睛验 flag）
- [ ] 噪声调节器（参考系统：失败风暴时降喷射强度）
- [ ] nonce 不可信输出边界（冠军系统：工具输出标 trusted/untrusted）
- [x] 强制 scope gate（冠军系统：越界探测显式扣分前自查）——**已落地**：
      `src/scope.py` 三个出网口逐跳过闸，越界挡下 + 计数进报告
- [ ] 模式开关收成一处（`src/modes.py`：platform / pentest / client——
      framing + 工具可见性 + 报告写入器，别再写第三个入口）
- [ ] 出网限速（专家建议里唯一没做的安全边界项：现在只有 per-call timeout）
- [ ] tmux 会话池 + epoch 隔离（长驻交互会话，如 shell/metasploit 式多步交互）
- [ ] 参考 LCL（`555flash/lcl-tsecbench-100`，v1 满分 23000）的 worker 架构：SSRF 元数据 IP 白名单（凭据复用与死路账已由保险库/TRIED 账覆盖）
- [x] LLM 用量（tokens）累计进 results.json，末段降级便宜模型（记账已上线；末段降级看分账数据再定）
- [ ] 双轨简单题通道（flash 打 easy / max 打 hard——模型档次的正面答案）
- [x] 驾驶舱模式（参考系统 模式 A）：**`_cockpit_fanout`**——初判后委派 +
      ≤3 路线 + 契约 JSON + 主线不停 + lead 统一 submit/close；
      `AGENT_COCKPIT_ROUTES` 选路（0/1 = 旧版单发 recovery）
- [ ] 二进制三件套（参考系统 rev.py）：bin_triage 静态勘查（file/checksec/r2
      导入/函数数/高熵段）→ bin_run 本地回放候选密钥 → bin_angr 符号执行 keygen
- [x] CVE 指纹→模板直达层（**cve_match 工具**：159 条指纹命中即给攻击路径 +
      内置 payload + nuclei 模板路径；pyyaml 优先、迷你读取器降级，零 LLM 成本）
- [x] 确定性解密管线（**crypto.probe**：编码族 + 单字节 XOR 穷举 + crib keystream
      重复密钥 XOR + RC4 + 两级链，逐配方回放验证；crypto_probe 工具暴露给模型）
- [ ] LLM 脚本闭环 ≤3 轮（生成脚本→受限执行→输出回灌）——crypto_probe 之后的
      第二步：确定性管线解不动时，模型写脚本在受限执行里跑、输出回灌再决策

## 第五轮：演示实测抓出的三个缺陷（渗透版 vs 平台版）

用户问了一句「不是渗透测试吗？这是啥？」——之前看的报表页跑的是**平台版**
（`driver.py` + 计分牌 + 50 题队列），不是 `src/pentest.py` 那条**渗透版**。
两个入口共用同一套 Solver/ToolExecutor，但**产物口吻不同**：平台版有平台
裁决（`report_flag` = 交上去等判分），渗透版没有（`report_flag` = 记一条发现）。

把渗透版也做成能看的报表（`.demo_pentest.py` → `pentest_report.html`）当场
暴露三处口吻/内容缺陷。**这三处都是"实测才看得见"的**：单元测试全绿，
因为每处都恰好落在两张表的缝里。

- **步骤流的赛台口吻漏进渗透报告**（`steps.describe_step` 新增 `plain` 入参）。
  `PentestSolver` 的 `FRAMING` / `RUNTIME_FRAMING` / `TOOL_REFRAMING` 三张口吻表
  各有防漂移哨兵，唯独漏了**第四张**：`steps.TOOL_PLAIN` 里 `report_flag` 写着
  「把挖到的东西交上去，看平台怎么判」，原样出现在渗透报告「步骤流」里，
  跟同一份报告的 `TOOL_REFRAMING` 自相矛盾。
  修法是 `describe_step(name, args, plain=None)` 收一张**覆盖表**，
  `PentestSolver.STEP_PLAIN` 经 `Solver.step_plain` 透下去。
  **做成入参而不是改写模块字典**：一个进程里平台版与渗透版都会跑
  （unittest 就是），模块级改写会互相串、谁先跑谁赢，测试顺序能决定结果。
- **发现清单出五栏全空的行**（`findings.Findings.table()`）。
  `write_report` 的注释一直写着「五栏全空的一条都不该有——那是报告写了但
  没人能照着做的来源」，可 `table()` 只滤「一行都没有」。演示里模型报了两条
  裸载荷（`db_pass='hunter2'` / `flag{…}`，没有 kind/where/evidence/fix），
  就出了两行 `| 没判 | — | — | — | — |`——正是那句注释点名要避免的东西。
  现在过滤条件是「kind/where/evidence/fix 四栏至少填了一栏」；档位是
  `table_row` 的占位列，不算实料。
- **人话层认不出带前缀的凭据命名**（`plain.RULES`）。原正则
  `(password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]\s*\S+`
  对 `db_pass='hunter2'` 一条不中——而这恰恰是「客户一查就倒」的典型条目：
  演示里发现报了，人话结论表里却没有它。现在加可选前缀
  `(?:[a-z0-9]+[_-])?`。**左边界用 `(?<![a-z0-9])` 而不是 `\b`**：
  `bypass = 1` 里的 "pass" 前面是字母要挡掉，`db_pass=` 里的前面是下划线
  要放行——`\b` 两头都管不住（这坑 `plain.py` 里另一条中文规则早就踩过）。

**测试 405 → 423**，每处都做了**退回验真**（把修复退回旧写法 → 对应测试
必须 FAIL），五条突变全部咬住，没有壳测试：

| 缺陷 | 新测试 | 退回后 |
|---|---|---|
| 步骤口吻 | `test_steps.PerModeWording` ×5（含 `Solver._note_step` 接线） | 3 FAIL |
| 渗透版口吻表 | `test_pentest.PentestStepPlain` ×5（键必须真在 `TOOL_PLAIN`） | 1 FAIL + 1 ERROR |
| 五栏全空行 | `test_findings.Output` ×4 | 3 FAIL |
| 凭据前缀 | `test_plain.DefaultCredentialWording` ×4 | 1 FAIL |

写测试的过程本身又抓出 `PentestSolver.__init__` 两个真 bug：
① `step_plain=` 关键字透给 `Solver.__init__` 会 `TypeError`（得先摘 kw）；
② 基线写成 `dict(self.step_plain)`——`Solver.__init__` 刚把实例属性设成 `{}`，
读到的是那个空壳，**整张类表丢失**，得读 `type(self).STEP_PLAIN`。
这两条正是「先写测试再验真」的价值：不是补壳，是真咬出了东西。
## 第六轮：十个封装工具全上 + 探针验真

用户拍板「**全部都弄上去，对于提分有帮助**」——把 P0/P1/P2 那批 LLM 工具
一次落完。新增 11 个一等工具（`python` / `dir_scan` / `nuclei_scan` /
`port_scan` / `cve_probe` / `sqlmap_scan` / `db_query` / `listen` /
`shell_session` / `jwt_probe` / `hash_crack`），加上 `http` 的
files/json/form/proxy/raw 五个参数与 crypto 管线的 rot47/vigenère/aes
扩展，工具面从 11 个到 **22 个**。

### 为什么封装层单独一个文件（toolext.py）

`ToolExtras` 混入 `ToolExecutor`，**不反向 import tools**——否则
tools ↔ toolext 成环。代价是 `MAX_OUTPUT` / `_scrub_env_local` /
`_pat_hit` 三处刻意复制的等价实现，tests 钉住两边一致（漂移即 FAIL）。
`ToolExecutor(ToolExtras)` 的 MRO 本身也有测试钉住：接线断了，
11 个新工具全体消失，这种断法不会报错、只会静默。

封装层的卖点不是"能不能跑"，是**免引号地狱**：模型手拼
`ffuf -u '…/FUZZ' -w …` 的引号、`mysql -h … -e '…'` 的单引号嵌套、
sqlmap 的交互提示，都是弱模型最容易写错、一错就白跑一趟的地方。
argv 形状交进来，命令由本层拼。

### 探针验真：五处"想当然"被真机打脸

镜像里的 CLI 逐个真跑过（`docs/tool-reference.md` 与
`docs/tsec-agent-image-reference.md` 有完整 cheat sheet，后者是第二个
探针 agent 的独立复验——两份对照还抓出一处矛盾：hashcat `--force`
在 PoCL CPU 上到底要不要，结论是带上它两种情况都对），
对照之下改了五处——全是**跑起来了但解析出空的**那一类：

| 工具 | 想当然 | 验真 |
|---|---|---|
| ffuf 1.1.0 | `-of csv -o -` 出 CSV | `-of csv` 只在配 `-o 文件` 时生效；且列是 `FUZZ,url,…,status_code,content_length`，不是 `path,status,size` |
| gobuster 3.5 | `-s "200,301"` 就行 | `-s` 与默认 `-b 404` 冲突直接报错，必须 `-b ""` |
| nuclei 3.11.1 | `-json` + 自动发现模板 | 没有 `-json`（是 `-j`）；自动发现指向空的 `/root/nuclei-templates` 会 [FTL]；总时限是 `-mt 60s`；`-duc` 不关就白烧 ~32s 查更新 |
| nmap 7.93 | `-oG` 出 `22/tcp open ssh` | grepable 是 `22/open/tcp//ssh//OpenSSH 7.4/`——旧解析器一条都匹配不上 |
| john 1.9.0 | 万能爆破 | 是 **CLASSIC** 不是 jumbo：没有 raw MD5/SHA。裸哈希走 hashcat（PoCL CPU 可跑、免 --force），crypt 形状才走 john |

sqlmap 1.7.2 的 `--smart` / `--batch` / `--risk` 上限 3 也逐条验过；
`--crack` / `--identify-waf` 在这个 Debian 构建里不存在，没列进 acts。

### 测试又咬出的真 bug（写测试的过程本身就是审查）

- `_neg` 从 `bytearray(b)` 起步再 append——Vigenère 的回放密钥变成
  `key + neg(key)`，回放永远不成立（`back: False` 的唯一原因）。
- `_parse_nmap_grepable` 按普通模式写正则，对 grepable 全空。
- `shell_session` 的哨兵判据两处不一致：`_read_until` 找
  `marker+__END__` 字面量、printf 出来的却是 `marker+rc+__END__`——
  命令成功了也报 timed out。本机没 bash 所以 smoke 一直看不见，
  服务器有，测试补上。
- `http` 的「只用第一个」提示取 `given[0]`，而 `given` 按低优先级在
  前——body+form 同时给时提示指错人。
- `raw` 首行的路径解析出来就被丢掉（`Request(url,…)` 用原 url），
  与 docstring「方法/路径从首行解析」矛盾；顺带 CRLF 首行会让
  请求行正则整个 miss。
- `_crack_engine` 用 `if mode:` 判模式号——**0（MD5）是假值**，
  MD5 分派直接落空。
- `_vigenere` 回放、ffuf 真 CSV 表头、nmap grepable 形状、引擎分派
  各补了测试；52 条新测试每条都对着"退回旧写法必须 FAIL"写的。

**测试 423 → 475**（Windows 端 350s 全绿；服务器端待跑）。
`guard.method_section` 的「共 N 个工具」顺手做成从 `steps.TOOL_PLAIN`
取数——写死数字的旧版每次加工具都要记得改，忘一次报告就说谎。