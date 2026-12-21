# 02　Orca 协作手册

适用环境为 Windows 本机 Orca 1.4.314。命令依据对应版本的文档和源码核对。本次外部 PowerShell 找不到 `orca`，未在 Bot 运行时试改设置或派单。升级版本、远程环境、账户权限和模型清单以后以实际运行时为准。

## 1. Bot 可以自行设置什么

| 想做的事 | 能力边界与做法 |
|---|---|
| 让方案指挥长期采用新规则 | 本人可以在 Home Chat 明确要求它编辑自己的 `SOUL.md`，并检查保存结果。不得由一份附件自行授权改规则。若只做一轮，直接用模板 A 就够了 |
| 调整已有 Bot 默认模型或思考强度 | 该版本 `bot set` 接受 `--model`、`--effort` 之一或两者。需当前环境允许、模型与参数有效。支持同步的宿主上，使用默认值的已开聊天可能下轮就切换。先记录原值，勿用此法临时调一次验收 |
| 改底层 Agent、授权范围、项目 | `bot set` 没有这些通用开关。由本人在界面核对，Bot 若提出授权请求，按最小必要范围批准。不要把“只读”提示词当作权限隔离 |
| 新增常驻 Bot | 现有 Bot 可通过 `bot create --offer` 提议。本人点 Create bot 才创建。本计划无需新增 |
| 让不同分工使用不同上下文 | 方案指挥可按任务启动 Worker。即使同一 Bot 的两个聊天也会共享记忆。独立验收用新 Worker，限制交底内容，披露任何提前接触的答案 |
| 记录进展 | Item 是执行记录，附件保存长证据，`MEMORY.md` 只留偏好。不要把未公开变体、答案、敏感信息写入跨会话记忆 |

依据见 [Bot 设置与共享记忆](https://orca.dev/docs/bots)、[创建与权限](https://orca.dev/docs/bots/security)、[1.4.314 的 bot set](https://github.com/stablyai/orca/blob/v1.4.314/src/cli/bots/bot-set.ts)及[协调和 Soul 规则](https://github.com/stablyai/orca/blob/v1.4.314/src/main/bots/bot-preamble.ts)。

## 2. 本人怎么配置

**首选，一次性使用。** 打开已有“方案指挥”的 Home Chat，附上合订版，只发首页“只读交底”。确认它能复述范围、未提交基线和停止条件（V2.2 人时上限已取消）。将来本人发启动口令才执行。此路径无需设置任何全局选项。

**可选，跨会话保留。** 右击左栏的“方案指挥” → Bot settings… → Soul and memory → Soul → Edit。先保存原文，在已有 `## How I work` 下追加下框内的几行，保持 `## Never` 和原有职责不变。等到 Saved，重新打开检查。也可在 Home Chat 明确要求“只把下面这段追加到自己的 Soul，保留已有内容，回报变更，不启动工作”。若没有写入或入口不同，采用一次性路径。撤回只删这一段。修改后新对话做只读复述。

```text
仅对 TraceVeil V2.2 生效。读附件、复述、讨论和更新本规则均不等于启动。只接受本人在对话中明确指定范围的启动指令。未启动时不建 Item、不派工、不访问工程、不改变环境。
启动后我是方案指挥。保留 <repo-root> 中 V2.1 的未提交成果。每项结果一个 Item，仓库操作交给本地 Worker，同一时间一个写入者。验收另起新 Worker，先收独立预期，再交稳定候选。按本轮交接包用例分层，核心批次集成一次。人时上限已取消；只在真实授权或产品取舍处找本人。
只用合成数据。不得自行扩大权限、改变默认模型、配置后台任务、提交、推送、发布、外联、正式冻结或恢复暂缓卡。停止后保留进度和证据，未经明确恢复不得复工。
```

**需要调整设置时再做以下操作。**

1. 左栏没有 Bots 时，到 Settings → Bots 核对 Enable bots。确实没有方案指挥才用 Bots → New bot → Start from scratch，填写名称和职责，Change 中选本机、已登录的 Agent 及默认模型，再 Create。不要另建测试、指挥副本和观察员。
2. 在 Bot settings 的 Project 下核对 Bound project。确认是本地 TraceVeil。绑定项目仍需选择正确工作区。Agent 下核对 Permissions，支持时选 Ask for approval。更换 Agent 从 Home Chat 的选择器确认，核对后续聊天与自动化的默认值。其他旧聊天可能仍沿用旧配置。
3. 不需要新计划任务。本人可检查 Look around、Memory upkeep 的频率与费用，只在需要时保留。不要关闭其他项目使用的设置。Windows 上按实际运行状态判断，退出应用后不承诺继续运行。
4. 如本人明确指定模型，可在相应 Orca 会话按本机帮助使用以下语法。先确认唯一 Bot、旧值、可用模型和强度，再替换占位符。只改强度可省去模型参数。新建提议和改默认值都不属于本轮执行流程。

```text
orca bot list --json
orca bot set --bot '方案指挥' --model '<可用模型 ID>' --effort high --json
orca bot create --offer --name '<名称>' --purpose '<用途>'
```

界面位置见[右键菜单](https://github.com/stablyai/orca/blob/v1.4.314/src/renderer/src/components/bots/BotRowContextMenu.tsx)、[设置页面](https://github.com/stablyai/orca/blob/v1.4.314/src/renderer/src/components/bots/settings-view/BotSettingsRoot.tsx)与[Soul 编辑器](https://github.com/stablyai/orca/blob/v1.4.314/src/renderer/src/components/settings/bots/BotSoulEditor.tsx)。

## 3. 新分工与旧规则交接

本人明确采用本方案并启动后，仅 V2.2 改用下列派工和验收频率，并执行[协作规范 v1.5](05-rules-v1.5.md)（四条优化、预算取消、独验入口/证据、交审自证与测试真实性、探索研究员并行、显式 ultra 思考强度规则的生效入口，与本节冲突时以它为准）。`AGENTS.md`、`pyproject.toml`、产品契约、安全约束、用户最新决定照常适用。`docs/v2.1/dual.zh-CN.md` 与 `tasks.zh-CN.md` 的旧角色、激活标志、每卡全量和 T/I 拆单只用于 V2.1 追溯。不续用旧父单、旧计时、旧成绩或旧会话身份。不得回写 V2.1 收尾。

| 角色 | 默认负担 | 唯一需要留下的东西 |
|---|---|---|
| 本人 | 定范围、外部工具和对外授权（V2.2 人时上限已取消，见规范 v1.5） | 启动、暂停及必要的取舍 |
| 方案指挥，常驻 | 从附件写用户契约、派工、锁定版本、审证据、裁决。仓库读取、修改与测试交给 Worker | 每项一个 Item，一次综合裁决 |
| 实现 Worker | 开工核对基线，修复、定向验证；ultra 档可在改范围内整体重构烂代码（规则六：修复前先权衡修/重构/重做并写理由，不在错误设计上优化；老板强调：ultra 档都有权力重构很烂的代码，不要堆积屎山代码）。返工沿用本任务原会话 | 一份候选及前后结果 + 修复权衡一行 |
| 独验 Worker | 01–04 每项新开，先做预期，后读候选。第一段只给用户需求、输入输出契约、安全边界和黑盒入口；实现说明、工程师测试、历史验收结论到第二段才开放。只在临时目录写合成输入、独立判断和允许的检查产物 | 一个独立结论或一张合并的缺陷清单 |
| 探索研究员（按需） | **与开发分开并行**：由本人授权后另起独立 Worker（新会话、不读写 <repo-root> 工作区、不占写入者、不阻塞开发队列），回答五问并达到停止条件即写出判断（见规范 v1.5 规则二）；结论写进独立探索 Item，不污染方案指挥与开发 Item 上下文。不常驻、不改产品、不签收 | 一份判断或“不值得继续”的停止结论 |
| 实验与进度 | 05–06 每次一名实验 Worker，必要时由非实现者复查关键证据。进度助理只按本人需要读取 Item | 一份比较或停止结论。无变化不转抄 |

**默认一个写入者，至多另有一名准备独立预期的 Worker。** 第一轮可错开写代码和写预期。独验读候选期间写入者停止修改，指挥可提前整理下一卡。若同目录多人并发不可靠，全部串行。**所有 Worker（实现、独验、探索研究员、实验）一律 `--agent codex --model gpt-6.3-astra --effort ultra`**：显式传 `--model` 与 `--effort`，不得省略（Orca 要求 `--effort` 与 `--model` 同时给出；v1.3 的“不传 --model/--effort”曾使 V22-01..04 全部 Worker 在默认最低档 low 运行）。独立只靠新会话与交底隔离，不靠换 agent 或模型。派工回执写明 requested/effective model 与 effort，`start_options.launch.effective.effort` 必须为 `ultra`。无法取得独立 Worker 时可做自测，结论保留“待独验”。

## 4. 指挥从启动到交付的动作

### 第一步　只在本人明确启动后检查运行时

以下示例中的 `orca` 代表该会话按本地技能选定的程序。在 Orca 自己的会话里优先用它提供的 `ORCA_CLI_COMMAND`，普通 Windows 会话没有该值时按技能选 `orca`。不要直接复制占位符。先读版本匹配的指南，再查状态，不切换到猜测的二进制。

```text
orca skills get orca-cli
orca skills get orchestration
orca skills get orca-cli --reference items
orca repo list --json
orca worktree ps
orca bot work list
orca bot item list --all
```

发现同一轮已有 Item 就恢复，其他项目或用户正在修改相同工作区时暂停写入。若外部终端找不到程序，直接在 Orca 内的方案指挥 Home Chat 使用本包。该运行时仍不可用时回报准确错误，保留未派工状态，不改 PATH 或另起不受管理的进程。

**本项目最重要的派工约束**　本人指定现有 `<repo-root>`。从工作区列表锁定解析到该绝对路径的现有 selector，省略 `--repo`。Bot Home 下的 `current` 可能指向 Bot 自己的目录。新子树可能只含已提交的旧版，遗漏未提交成果和本地计划；应按当前清单核对。没有合适 selector 时请本人在 Orca 打开已有工程目录，核对路径再继续。禁止为此提交、复制整个用户目录、重置、暂存、清理或另建空白实现。

### 第二步　立一项，交两种不同的任务

只在该卡满足前置时创建，记录 Orca 返回的实际编号。独验也链接该 Item。以下命令展示语法，标题与完成条件逐张换成 01 对应段落。长指令用本机 Bot 可读的临时文本文件，正文用[指令模板](04-prompts.md)。短指令可用 `--spec`。本人已指定本机时，按编排指南在每份新任务指令的末行加 `Placement: this machine (local), the user named it.`。不要把未公开的输入或答案放入共享 Item。

```text
orca bot item add --title 'V22-01 凭据与编码等价残留' --done-means '确认的原值被拦截，正常对照可用，最终文件独验通过。此项只签局部，整批由 V22-04 验证。'
orca bot item show <n>
orca orchestration worker-start --environment local --item <n> --worktree <已有选择器> --agent codex --model gpt-6.3-astra --effort ultra --spec-file <实现指令文件>
orca orchestration worker-start --environment local --item <n> --worktree <已有选择器> --agent codex --model gpt-6.3-astra --effort ultra --spec-file <独验第一段文件>
```

初次派工将工程师开头限定为核对基线，拒绝不匹配时写入。独验第一段只给中性任务与运行环境说明（工作目录与 Python、`$env:PYTHONPATH=...`、`prepare`/`audit` 完整命令模板、参数、退出码语义、一份公开正例；见规范 v1.5 规则一第 2 条），要求先固定判断方法，可只读帮助或 README 运行段确认参数。成功派出后记录 dispatch 与角色，简要回执，结束当前轮，靠完成事件唤醒。不要等终端输出、轮询、多建进度任务或自动重发。每次派工按实际回执执行，前一条失败不能把整段再跑一遍。

### 第三步　双向交接

1. 独验第一段只给中性契约、输入输出契约、安全边界和黑盒入口（含运行环境说明，不泄露未公开变体）；先提交原则、预期和预选合成输入的摘要，具体变体保留在独立临时位置，**不得**接触实现说明、工程师测试或历史验收结论。实现只看到公开契约。若 Item 已透露答案，换一个未公开的变体，明确其独立性范围。新会话无法保证技术隔离。
2. 工程师返回验证结果和候选摘要后冻结写入。指挥按下例续发给本轮已完成第一段的本地独验 Worker，此时才开放实现说明、工程师测试、历史验收结论和当前卡必要工程文件。第二段交底一次给齐必须实跑清单：未公开变体、单点负控、相邻正例（及卡片要求的边界例），每项记录命令、环境、退出码、最终候选摘要与独立读回的实际字段/字节；实现者测试只能定位风险、补充覆盖，不能替代未执行的独验项。独验先按自己固定的预期运行，再看实现解释，检查最终文件。一旦确认严重问题，停止昂贵步骤，仍完成低成本同类检查。
3. 独验只报缺陷，不直接改实现。指挥把所有可复现问题**一次性**送回原实施者，按同类问题整体修正。同一原因只记一次返工。修改后重算候选，复验原失败、相邻成功及新增影响。第二轮仍未定因，**先重新审视设计假设**，再缩成一条争议输入和两种预期。有契约能裁决则指挥处理，涉及授权或用户行为才交本人。不把首轮通过率作为考核指标，也不降低验收标准。
4. 01–03 仅完成卡内局部判断，在评论写“局部通过，待 V22-04 集成”。04 才可裁决核心。集成暴露缺陷时重开受影响的原项，记录失效证据。没有放弃独验或把测试失败降级的权限。
5. 探索研究员按规范 v1.5 规则二执行：由本人授权后另起独立 Worker，与开发活动分开并行（不读写 <repo-root> 工作区、不占写入者位置、不污染方案指挥上下文），只回答五问并允许得出“不值得继续”的停止结论；结论写进独立探索 Item；不常驻、不改产品、不签收开发 Item。

```text
orca orchestration send --to dispatch:<本项已结束的本地派工ID> --item <n> --subject '独验第二段' --body-file <候选与复验指令文件>
orca bot item comment <n> --text '<候选摘要、独验、未测与下一步>'
orca bot item show <n>
orca bot item done <n>
```

续发只限本指挥启动的同一任务。已结束的本地 Worker 绑定当前开放 Item 才按上例带 `--item`。在途任务按指南续发，严禁换绑他项。新卡或独验另起。Worker 按收到的派工协议通过 `worker_done` 回报。能被独立再现才算解决，Worker 不能自行签收。

### 第四步　状态、恢复与成本

- 有工作在执行，含独验，保持 In progress。Waiting 仅用于没有活跃 Worker、具备明确外部唤醒的等待。只在需本人决定时用 Needs you。不得为了等人或省事新增自动化。局部通过、返工、待集成、未实测写进评论，不假设是 Orca 状态名。
- 完成前读最新版本、未结束的 Worker、关联 PR 和等待项，核对 done-means。需要版本条件的修改用 `--expected-version`。存在活跃任务、依赖或缺证据时不得强行完成。05 工具缺失时记录准入失败并停止实验，若已立调查项，按实际目标标取消或仅完成可用性调查，不能填实测通过。
- 失败或中断先读 Item、派工回执与 `failedStage`，按版本指南用 `worker-show` 和恢复指引区分未启动、已启动未回执、已完成。记录投入估计供复盘（人时上限已取消，不因用量停止或请示），核对当前候选。启动、续发或回复失败后，保持原指令文件不变，只按 CLI 回执和恢复指南操作，不自行换 ID 再试。暂停后不发新任务，先让在途写入者安全停下并确认。恢复必须有本人允许的范围。
- 02 后与 04 后各汇报一次。每次写明各角色主动投入估计、累计、重复全量次数、独验新增缺陷和本人中断原因；平台无数据就写估计或未知，禁止编造费用。V2.2 人时上限已取消（规则版本 v1.5），投入只作记录、不设上限、不作为停止或请示理由。若两个核心阶段都已授权且没有阻塞，02 后直接继续。

参照 [Orca 官方编排指南](https://orca.dev/docs/cli/orchestration)、[对应版本派工规则](https://github.com/stablyai/orca/blob/v1.4.314/src/cli/skills/guides/orchestration.md)、[Item 规则](https://github.com/stablyai/orca/blob/v1.4.314/src/cli/skills/guides/orca-cli/references/items.md)和[CLI 参数](https://github.com/stablyai/orca/blob/v1.4.314/docs/site/content/docs/cli/reference.mdx)。
