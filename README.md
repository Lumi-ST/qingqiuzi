# 青丘子 (Qingqiuzi)

九尾狐学者——腾讯 TSecBench 网络攻防评测的自研解题 Agent。

《山海经·南山经》："青丘之山……有兽焉，其状如狐而九尾……食者不蛊。"
一狐九尾：driver 之狐 + 八专家角色池。食者不蛊——不被靶子蛊。

## Features

- **单一模型链**——OpenAI 兼容接口，模型链可配（`.env`）
- **八专家角色池驾驶舱**——指纹选角：题面/探针/账本信号确定性地选出 ≤3 条并行专家路线，契约 JSON 回报
- **确定性攻击面**——crypto 解密管线（配方链 + 回放验证）+ 88 条 CVE 指纹直达，零 LLM 成本
- **破甲教条**——拒答形状探测 + 专门 nudge，"靶场吞噬一切"
- **三账本记忆**——ASSETS / FACTS / TRIED，解出题经验归档跨题注入
- **预算与调度**——首轮快扫全部题、高分题优先排队、无新线索早停、已落旗题预算加倍
- **步骤白话流**——每一步配一句人话（确定性映射，零 token、每步必有）：运行日志 / `events.jsonl` / 报表页时间线 / 渗透报告四处同源
- **单文件报表页**——`tools/run_report.py`：汇总卡片 / 得分曲线 / 逐题契约 / 事件时间线，零依赖离线可开
- **纯 Python 标准库**——零第三方依赖；456MB 镜像开机即解题
- **217 项测试**——unittest，Windows + Ubuntu 双端绿，CI 自动回归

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
里就是"记一条发现"，没有平台裁决。换掉的只有"谁在评分"的措辞
（`PentestSolver.FRAMING` 子串替换；`tests/test_pentest.py` 有一条哨兵用例
逐键断言 FRAMING 仍是 agent.py 里的真实子串，措辞漂移即报警，不会静默退回
赛台口吻）。

```bash
# 构建渗透版（与平台版共用同一 Dockerfile）
docker build -f docker/Dockerfile \
    --build-arg ENTRYPOINT_SCRIPT=entrypoint-pentest.sh \
    -t qingqiuzi-pentest:latest .

# 打一枪出报告
docker run --rm -e AGENT_API_KEY -e AGENT_MODELS \
    -e PENTEST_TARGET=https://10.0.0.5/ -e PENTEST_GOALS="拿 flag" \
    qingqiuzi-pentest:latest

# 本地运行器（等价 scripts/run_local.sh，只是不需要平台 env）
./scripts/run_local_pentest.sh https://10.0.0.5/ "拿 flag, 找内网跳板"

# 直接跑 CLI；--chat 跑完进 REPL 接着打（账本跨轮累积）
python3 src/pentest.py -t 10.0.0.5:1337 -g "协议题" --chat
```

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

全量清单见 `.env.example` 与 `src/config.py`。

## 架构

```
src/
  main.py         入口——启动即自动解题
  driver.py       编排：对账 → 调度 → 时间盒解题 → 关容器
  agent.py        LLM + 工具循环（系统提示 / 预算 / 停转 nudge）
  pentest.py      内部渗透版入口——无平台契约，指着靶机打 + 出报告
  llm.py          OpenAI 兼容客户端（回退链 / 截断重试 / token 记账）
  tools.py        工具执行器（http/shell/tcp/nmap/sqlmap 等 11 工具，session 隔离）
  steps.py        步骤白话解：工具调用 -> 一句人话（确定性映射，零 token）
  crypto.py       确定性解密管线
  bench_client.py 平台 HTTP 客户端
  knowledge/      攻击教范 + playbook（base/flaghunt/privesc/pivot/cve/web…）
kb/               1293 文件技能库（GTFOBins/payloads/技能包/索引）
tests/            217 项
tools/            run_report.py 报表页 + events CSV 挖掘
docker/           Dockerfile（两镜像共用）+ entrypoint.sh / entrypoint-pentest.sh
```

## 报表页

```bash
python3 tools/run_report.py --state /work/.state --out /work/run_report.html
```

读 `results.json` / `events.jsonl` / `summary.json`，出单文件 HTML：汇总卡片、得分曲线、逐题卡片（含路线契约）、事件时间线（分组过滤）。镜像内也带（`/opt/agent/tools/`）。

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
映射表分两层：11 个工具各一句兜底，shell 再认出 nmap / sqlmap / hydra / john /
gobuster / … 换成具体那句（`sudo`/`timeout` 等包装先剥掉，否则认不出真命令）。
`tests/test_steps.py` 钉住工具清单与映射表一一对应——加工具忘了配白话解会被
钉出来。

## 开发账本

逐批开发记录（含参考源对照表与踩坑账）在 [docs/devlog.md](docs/devlog.md)。

## Attribution

- `kb/`——vendored from [555flash/lcl-tsecbench-100](https://github.com/555flash/lcl-tsecbench-100) 的 kb/
- `vendor/`——[projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei) 模板库
- 方法论血统（借鉴不照抄）：evidence-backed findings + Planner–Worker 角色池——全对照表见 [docs/devlog.md](docs/devlog.md)

## License

[MIT](LICENSE)。vendored 资产按上游各自许可证。
