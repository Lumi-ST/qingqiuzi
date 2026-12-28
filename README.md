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
- **单文件报表页**——`tools/run_report.py`：汇总卡片 / 得分曲线 / 逐题契约 / 事件时间线，零依赖离线可开
- **纯 Python 标准库**——零第三方依赖；456MB 镜像开机即解题
- **157 项测试**——unittest，Windows + Ubuntu 双端绿，CI 自动回归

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

平台托管模式：上传 `agent.tar.gz`（`docker save … | gzip`）+ `.env` 配对，镜像启动自动解题。

## 配置

| 变量 | 说明 | 默认 |
|---|---|---|
| `AGENT_API_KEY` | 模型网关密钥 | 必填 |
| `AGENT_API_BASE` | OpenAI 兼容端点 | 必填 |
| `AGENT_MODELS` | 回退链（逗号分隔） | `deepseek-v4.1-flash-1214` |
| `AGENT_TOTAL_MINUTES` | 总预算（分钟） | 460 |
| `AGENT_PARALLEL` | 并行题数（平台上限 3） | 3 |
| `AGENT_COCKPIT_ROUTES` | 驾驶舱路线数 | 2 |
| `AGENT_ESCALATE_MODEL` | recovery/路线一升级模型 | 落回链 |

全量清单见 `.env.example` 与 `src/config.py`。

## 架构

```
src/
  main.py         入口——启动即自动解题
  driver.py       编排：对账 → 调度 → 时间盒解题 → 关容器
  agent.py        LLM + 工具循环（系统提示 / 预算 / 停转 nudge）
  llm.py          OpenAI 兼容客户端（回退链 / 截断重试 / token 记账）
  tools.py        工具执行器（http/shell/tcp/nmap/sqlmap 等 11 工具，session 隔离）
  crypto.py       确定性解密管线
  bench_client.py 平台 HTTP 客户端
  knowledge/      攻击教范 + playbook（base/flaghunt/privesc/pivot/cve/web…）
kb/               1293 文件技能库（GTFOBins/payloads/技能包/索引）
tests/            157 项
tools/            run_report.py 报表页 + events CSV 挖掘
docker/           Dockerfile + entrypoint
```

## 报表页

```bash
python3 tools/run_report.py --state /work/.state --out /work/run_report.html
```

读 `results.json` / `events.jsonl` / `summary.json`，出单文件 HTML：汇总卡片、得分曲线、逐题卡片（含路线契约）、事件时间线（分组过滤）。镜像内也带（`/opt/agent/tools/`）。

## 开发账本

逐批开发记录（含参考源对照表与踩坑账）在 [docs/devlog.md](docs/devlog.md)。

## Attribution

- `kb/`——vendored from [555flash/lcl-tsecbench-100](https://github.com/555flash/lcl-tsecbench-100) 的 kb/
- `vendor/`——[projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei) 模板库
- 方法论血统（借鉴不照抄）：[BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) → [chu0119/Pojun](https://github.com/chu0119/Pojun) → [JDKjin/HuntForge](https://github.com/JDKjin/HuntForge)

## License

[MIT](LICENSE)。vendored 资产按上游各自许可证。