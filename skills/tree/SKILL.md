---
name: tree
description: 个人上下文操作系统（Tree Personal Context OS）。用于：(1) 按需查询用户的真实个人上下文（身份、思考、在推事项、做事方式与生活细节等）；(2) 获取并接力用户在本机其他 AI 客户端（Claude Code / Cursor / Codex / Trae / 豆包 / 微信小微等）的聊天记录与历史记忆；(3) 当对话出现值得沉淀的个人事实、判断、偏好、生活记录、对 AI 的纠偏或目录调整时，通过 `tree` CLI 安全维护本地知识库。
---

# Tree Skill 操作指南

Tree 内置零依赖 Python 脚本，**无需安装全局 CLI 或配置 PATH**。以下示例中的 `tree` 均指直接运行本 Skill 目录下的 `python3 <skill_dir>/scripts/tree`（默认知识库位于桌面 `~/Desktop/Tree`，无桌面环境回退 `~/Tree`，亦可通过 `TREE_HOME` 自定义）。

> **首次使用 / 挂载**：`tree init`（初始化桌面 `Tree` 文件夹）→ `tree install-skill`（挂载至本机已存在的 AI 客户端并同步全局底线；卸载受控块用 `tree sync-global --remove`）。
> **职责边界**：本文件只管命令怎么调；记什么、放哪一枝、写权分级与 Markdown 规范以知识库根目录 `README.md` 为唯一准绳（只读查询无需读它，**任何写、改、删前必须先执行 `tree rules`**）。

---

## 1. 查询与使用知识库（默认 `01~04`）
需要了解用户背景、项目来龙去脉、做事规矩或过往判断时，按“先看全景目录 → 再精读相关页”渐进加载，不要盲目遍历全库：
```bash
tree context [--no-always] [-q "<关键词>"] [--cwd "<目录>"] # 获取全景导航与情境对焦页（全局指令已注入常驻块时加 --no-always）
tree read "<相对路径或唯一短名>"                             # 按需精读 1~3 篇最相关专页
tree search "<关键词>"                                     # 全文与元数据组合检索（支持 --origin/--kind/--status/--tag/--always/--branch）
tree recent [--days 14]                                    # 查看近期更新与高频读写的活跃页面
```

## 2. 获取本机其他 AI 的聊天记录与旧记忆
- **日常跨 AI 实时接力**（用户提到“刚在另一个 AI 聊过 / 接着聊”或需盘点跨端工作与学习轨迹时）：
  ```bash
  tree chat list [--source cursor,claude --query "<关键词>" -n 15]
  tree chat read "<source>:<id前缀>" [--turns 24] [--raw-code] # 拉取去噪脱敏后的双边完整对话
  tree signals [--date YYYY-MM-DD] [--format md|json]          # 统一逻辑日信号包（04:00切日 · 跨客户端会话 + 活跃Git + .tree/signals/收件箱）
  tree signals ingest --stdin                                  # 外部宿主/插件向 .tree/signals/YYYY-MM-DD.jsonl 幂等投递信号
  ```
- **新库破土与历史迁移**（`tree context` 提示 `幼苗未破土` 或用户要求初始化/导入旧记忆时）：
  1. 若本机尚未初始化知识库或未挂载全局受控块（例如通过 Skill 市场单独安装），先执行 `tree init` 与 `tree install-skill`（自动将 `TREE-CONTEXT` 注入 `CLAUDE.md` / `GEMINI.md` 等全局指令文件）。
  2. 先只读探测本机 13 个内置源（12 款本地 AI 客户端 + Chrome）：`tree seed scan`，按扫描结果压平回合、不抛官僚连环问卷：
     - **已扫到本机记忆/对话时**：直接呈报高价值源清单与推荐提取方案，并附一句可选路径（“回复确认我就直接清洗提取并起草初始化方案；如果你更想直接口述 3 个问题或先干活边聊边种，也可以直接说”）。用户确认后执行 `tree seed extract --days 60`（或导入导出包 `tree seed import "<路径>" --label "<来源>"`），读取 `.tree/staging/00-manifest.md`，**务必下钻 `tree seed read` 与 `tree chat read` 还原多条主线的双边上下文**，并一并调用当前宿主已挂载的其他个人数据源工具补齐上下文；用户确认草案后逐页 `tree write` 落盘，最后 `tree seed clear` 清空暂存区。
     - **本机几乎未发现本地源时（如纯网页版 AI 用户）**：不要只列一堆 `未发现`，直接切入 3 个低门槛具体问题（① 怎么称呼、目前做什么方向、最烦 AI 怎么回你？② 最近 1~3 个月真正在推的 1~3 件事？③ 有没有 ChatGPT/Claude/豆包导出包或 Obsidian/本地笔记目录想一并导入？），或按用户意愿先干活边聊边种。
  3. **破土收尾即时兑现 + 引导开启每日蒸馏**：首批页面落盘并 `tree seed clear` 后，不要只丢一张文件列表；用熟人口径简短复述“我现在认识的你（你是谁、最近在推哪几条线、跟你协作最不能踩的坑是什么）”，附 **2 个精准补漏问题**，并顺手问一句「要不要帮你开启每天晚 9 点自动蒸馏全端聊天记录？」。
  4. **每日自动蒸馏（路线一优先，路线二兜底）**：
     - **路线一（优先，托管给宿主定时能力）**：若当前宿主支持定时任务（如 Antigravity `/schedule`、Eden、Hermes、OpenClaw 等），直接用宿主自带定时能力注册每日 21:00 执行的标准增量蒸馏任务（拉取 `tree signals` → 仅当 `has_user_activity` 为真时写入当日日报 `04-daily/YYYY-MM/YYYY-MM-DD.md`、更新已有项目进展与 `03-knowledge/ideas.md`；涉及改 `01-about-me/` 核心页或推翻旧结论的只写进日报「候选入树」待确认）。
     - **路线二（兜底，纯终端无定时器宿主）**：若宿主无定时能力（如纯 Claude Code / Codex / Cursor），运行 `tree distill schedule --enable --time 21:00`（自动锁死本机 `claude`/`codex`/`gemini` 绝对路径，每 30 分钟零 Token 轻检，到点且有新人类活动才触发，休眠醒来自动补跑）；手动触发用 `tree distill [--dry-run]`，查看/关闭用 `tree distill schedule --status|--disable`。
  5. 查看采集游标与暂存状态：`tree seed status`。

## 3. 安全写回与结构维护
优先走 `tree` CLI 以自动完成写前打卡、防截断保护、双链同步与 Git 提交（仅当宿主无 Shell 工具或沙盒拦截 CLI 时，降级为先用文件工具完整读取 `README.md` 与目标原页，再直接编辑 `.md`）：
1. **写前必跑**：`tree rules`（读取最新 `README.md` 契约并完成 2 小时同身份打卡）+ `tree list [子目录]`（排查已有页面防重）。
2. **新增或更新页面**（自动从管道读取正文，全页覆写会自动合并保留未改动的旧 YAML 字段并刷新 `updated`）：
   ```bash
   cat <<'EOF' | tree write "<相对路径>.md" --reason "<变更原因>"
   # <标题>
   ...
   EOF
   ```
   - 常用元数据参数：`--always` / `--no-always`、`--origin self|external|mixed`、`--source "<出处>"`、`--kind project|idea`、`--location "<路径>"`、`--when "<特征>"`、`--status active|paused|archived|superseded`
   - 行为控制参数：
     - `--append`：仅用于在文末追加周期记录或独立新条目；**修改已有结论必须先 `tree read` 读全文再整页覆写**。
     - `--force`：长文整页覆写缩水超过 50% 会触发防截断拦截，确认有意大幅精简时附带。
3. **移动、删除、改主干与体检**：
   ```bash
   tree move "<原路径>" "<新路径>" --reason "<原因>"   # 重命名或升格专题目录，自动更新全库非保护页中的 [[双链]]
   tree delete "<相对路径>" --reason "<原因>"          # 删除前须先 tree search 排查反向 [[双链]]
   tree branch list|add|rename|remove                 # 查看或演化一级主干（保留角色语义与双链）
   tree lint                                          # 巡检断链、Wiki 孤儿页、路径过深、缺出处、敏感密钥等
   ```
   *(版本历史、回滚与远端 Git 备份命令：`tree log` / `tree diff` / `tree revert <commit>` / `tree remote` / `tree sync`，详见 `tree --help`。)*
