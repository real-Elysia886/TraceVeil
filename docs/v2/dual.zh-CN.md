# TraceVeil V2 双端开发规则

适用于用户从 Concord 启动台激活的 Antigravity 和 Codex 桌面端。用户用的[面板填写单](launcher.zh-CN.md)无需代理读取。执行时只看自己本轮的简报、[仓库规则](../../AGENTS.md)、[总计划](../TraceVeil-v2-plan.zh-CN.md)第 2、3、4、6 节、[第一册](tasks-01-04.zh-CN.md)共同技术约定和[第二册](tasks-05-09.zh-CN.md)等相关卡片。双端采用本文的派单、交审与等待规则，跳过通用启动正文。

## 1. 决策权和目标

**Antigravity 唯一指挥。** 负责产品取舍、创意验证、架构和接口、关键算法、优先级、派单与终审。亲自写核心路径，安排另一端并行。可以在约定需求内重构、改变实现、按反例修订设计。每个里程碑先明确用户会看到什么变化，再选能证实它的演示和反例。记录重要决定的依据和放弃了什么。

**Codex 单卡执行。** 按指挥给出的输入、预期、反例和边界，自己完成实现、定向测试、回归和证据。发现问题可质疑并给最小可行修正。产品路线、共享接口变更和是否验收由指挥裁决。未获派、派单被撤回或没有核实身份时不写入。双方均不再派生代理。

**首个里程碑**　离线运行 `py -3.13 -m traceveil demo`，展示四种结果 `A1+A2 / 空 / A2 / A1`。重点是第三种和第四种各命中一条，第三种指向 88 行，第四种才是 `(G1,A1,TimeoutError,42)`。这条命令由 `V2-01-06` 交付。再从干净副本复跑，随后推进真实候选字节独立核验 `V2-03-10` 和 `audit` 入口 `V2-04-03`。以证据判断完成度，无须在一轮内做完所有卡。

## 2. 58 张卡由谁主做

每行序号补上阶段前缀即为原卡号。例如阶段 03 的 07 对应 `V2-03-07`。表内为默认实现者，**所有卡都由 Antigravity 终审**。任务详细技术方案、依赖、验收标准和测试方法以原卡为准。表格供脚本读取，两位序号用逗号分隔，无任务填 `-`。

| 阶段 | Antigravity 主责 | Codex 主责 | 本阶段的交接重点 |
|---|---|---|---|
| 01 | 01,05,08 | 02,03,04,06,07 | 指挥定契约、生成候选、验冷启动。执行端手写真值、独立查询、接演示和检查清单 |
| 02 | 03,04,07 | 01,02,05,06 | 指挥设计堆栈、终端边界和交互。执行端按定稿规则处理读取、JSONL 和检测 |
| 03 | 01,03,05,06,07,08,10 | 02,04,09 | 指挥负责冲突、字段投影、独立验证和快照。执行端实现别名、序列化和报告 |
| 04 | 04,05,09 | 01,02,03,06,07,08,10 | 指挥设计真实体验与试用。执行端接 CLI、集成回归、打包和平台验证 |
| 05 | 01,02,04 | 03 | 指挥定外部契约和评测规则。执行端按清单核对参赛材料 |
| 06 | 04,05,06,08 | 01,02,03,07 | 指挥保证对照公平和统计可信。执行端造合成样本、接 bench |
| 07 | 01,04 | 02,03 | 指挥主导接入与采用问题。执行端做下游复现和性能测量 |
| 08 | 01,03,04 | 02 | 指挥负责评测入口、发布判定和答辩。执行端核验安装包 |
| 09 | 02,03 | 01 | 指挥做复现包和总验收。执行端整理可查的贡献与评审台账 |

分工表只提供候选。指挥可依据负载、依赖和缺陷改派。改派时明确记录卡号、原主责、新主责、理由和接口边界，用 `transfer_work` 处理已有认领。未经原持有人实际移交不得并写。执行端没有自由领卡权限。

## 3. 启动与第一轮派单

1. 两端在仓库根目录检查 `.concord/ACTIVE`。仅提取 `taskId` 和 `activatedAt`，不要显示文件原文。分别读自己的 `ANTIGRAVITY_BRIEF.md` 或 `CODEX_BRIEF.md`，核对目录和父任务号。用 `inspect_work` 核对工作区、父单、会话真实身份和参与者。排除无关会话，不能猜 ID 或冒用旧身份。身份冲突时保留一位写入者，另一端只做只读复核。
2. 以面板父单 ID 作为轮次号。默认截止为激活时间加 4 小时，用户另定时限优先。下方输出示例命令只选取所需字段。切卡、同轮重启和上下文压缩均沿用原截止时间。每次领卡、交审、唤醒时检查有效标记、轮次、时间和父单里最新用户决定。标记缺失、轮次改变或用户叫停时停止本轮派单与写入，保留本地交接说明，不进入下一轮。

```powershell
if (-not (Test-Path -LiteralPath '.concord/ACTIVE' -PathType Leaf)) { throw '未激活' }
$round = Get-Content -Raw -Encoding UTF8 -LiteralPath '.concord/ACTIVE' |
    ConvertFrom-Json | Select-Object taskId, activatedAt
$deadline = ([DateTimeOffset]$round.activatedAt).AddHours(4)
$round.taskId
$deadline.ToLocalTime().ToString('o')
```

3. 父单由 `human:launcher` 持有，保留给启动台。不要用 `start_work` 抢父单，也不要在父单上提交完成。查工作区和候选卡现状，尤其是已分派、待审和未结束的卡。`inspect_work(task_id=…)` 用于查询，`start_work` 用于认领，拿后者查状态可能重开已有成果。
4. **先派单再等待。** 新项目由 Antigravity 在 `V2-01-01` 上 `start_work` 注册，马上用 `update_work(operation=record, kind=finding, task_id=父单)` 记录本轮 `DISPATCH`，随后开始自己的卡。若已有进度，先处理待审，选择自己的首张合格卡或用已注册身份派单。Codex 在线时另发同序号实时 `prompt`。它尚未上线时，父单记录供其稍后核对，无需等它应答才开工。若缺派单，Codex 只做环境核对并联系指挥申请，不能从表格推定已派。
5. 每份派单带指挥真实 ID、目标会话或本轮唯一 Codex、递增序号、共同截止时间和最多两张有序候选卡。首次仅一个 Codex 时可先指明角色，见到实际 ID 后绑定。多会话不明确时先核对。新单明确替代哪份未开始队列，保留继续授权的编号。已在做的卡需明确暂停和交接。重复通知按轮次和序号去重。将卡片的验收、测试和非目标随派单交代清楚。以下尖括号在发送时换成实际值。

```text
TV2PAIR <父单ID> DISPATCH 01 lead=<实际ID> to=<本轮唯一Codex> until=<含时区截止时间>
依次授权 V2-01-02、V2-01-03，一次只写一张。交审后若互不影响可做第二张。
02 用两份各两条的合成 JSONL 和无 id 变体手写真值，预期唯一 (G1,A1,TimeoutError,42)。篡改行号、重复记录应失败。不得导入产品生成真值。
03 用子进程回归旧命令和五个例子，预期 0/1/1/1/0，坏输入 2。别改旧接口。两张均按原卡完成全部测试。
我负责 V2-01-01 的公共类型与版本。需要改公共接口时先发反例。
```

### 第一阶段调度顺序

| 条件 | Antigravity 先做什么 | Codex 在获派后做什么 |
|---|---|---|
| 空仓起步 | 领取 01-01，派出首单，记录基线，再做契约 | 01-02 交审后转 01-03 |
| 01-02 验收通过 | 01-03 未开工就续派 01-03、01-04。01-03 在手或已验收才派 01-04、01-07。01-01 也完成后做 01-05 | 优先完成 01-03 和 01-04，等待集成期间做 01-07 |
| 01-03、04、05 均完成 | 及时派 01-06，给出四种预期。优先处理交审，空档可推进 03-05 | 在手卡结束后优先做 01-06。未开始的 01-07 留在新单里 |
| 01-06、07 均完成 | 做 01-08 干净副本复现，布局下一阶段 | 按新单优先接 02-01、02-02，后者等前者通过 |

表中短号均按所在阶段展开。时间充足时持续调度到下一里程碑。每次交审、发生阻塞、队列仅余一张或阶段通过时，指挥查看依赖和在手卡，主动补单。优先解锁关键依赖。若指挥暂时没有可写的自有卡，先审交付，再做独立反例或明确改派空闲卡给自己。

## 4. 每卡循环

**核对状态。** 首次由指挥记录 Git 分支、未跟踪文件、现有改动和基线测试。无初始提交时也要逐文件核查。两端用同一 Python 3.11+ 环境。以下在 Windows 仓库根目录运行。

```powershell
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:PYTHONPATH = Join-Path $PWD 'src'
py -3.13 scripts/v2_tasks.py check
py -3.13 -m unittest discover -s tests -q
py -3.13 scripts/v2_tasks.py show V2-01-02
```

**筛选。** 把 `inspect_work` 已核实的完整状态传入下列只读工具。`--done` 只能列有成果、测试和全部前置证据的 `complete` 卡。占用、交审、待接手列 `--busy`，停滞或关闭未验收列 `--blocked`。同卡只入一组，空组省略。确认过期证据前也不解锁后继。下面依次示范空状态、首单和模拟续派。

```powershell
py -3.13 scripts/v2_tasks.py ready --role antigravity
py -3.13 scripts/v2_tasks.py ready --role codex --approved V2-01-02 V2-01-03
py -3.13 scripts/v2_tasks.py ready --done V2-01-02 --busy V2-01-01 V2-01-03 --role codex --approved V2-01-04 V2-01-07 --json
```

`--role` 按默认分工筛选，`--approved` 只保留传入单中就绪的卡并保留顺序。明确跨角色改派时保留 `--approved`、省略 `--role`。工具不连接 Concord，也不验证授权。Codex 没有派单就不执行选卡。候选为空时核查未处理的评审和阻塞，不扩大授权。

**认领。** 写前逐卡 `inspect_work`。新卡用 `start_work(kind=真实客户端, task_id=完整卡号, parent_task_id=本轮父单, title=卡名, modules=预计模块)` 或填 `expected_files`。既有卡沿用原卡号和原父子关系，新轮次写入进度。若已有待接手指派，核查收件人后接手并在编辑前 `start_work`。重叠先协调。每人只同时编辑一张卡，审查另一张时保持只读。范围按验收需要可跨文件调整，涉及共享入口时先商定唯一写入者。

**实现。** 先写能检出真实错误的反例，再打通正例。每张代码卡执行定向测试、全量测试和卡片专用检查。示例 `py -3.13 -m unittest discover -s tests -v -k v2_01_04`，按真实用例名调整。零项、跳过关键断言、只跑语法检查均不通过。材料类实际复跑核查。不得降标、硬编码答案或虚报平台实测。独立核验只读输入、策略、明确标注和最终候选字节，不读生成器映射或中间结论。

**进度。** 首次认领、关键决定、连续约 25 分钟、发生阻塞、切换任务或上下文压缩前，持有人用 `update_work(kind=progress)` 记录 `TV2PAIR 轮次 / 截止 / 卡号 / 已改 / 命令与结果 / 风险 / 下一步`。必要时用 `decision` 或 `blocker`。不泄露原文、另一方简报或私下叮嘱。遵守用户授权，只做本地可逆的开发和验证。禁止真凭据、擅开正式冻结集、破坏既有改动、对外提交或发布。

## 5. 谁验收，谁完成

本机 Concord 0.29.0 按以下流程执行。每次 `transfer_work` 和 `finish_work` 前用 `inspect_work(task_id=卡号)` 取最新 `task.version` 填 `expected_version`。操作后复查 `status`、`agentId` 和 `assignedAgentId`，不能仅凭命令退出码认定接手成功。发生冲突先重新读取，禁止强抢。

| 时机 | 动作 | 预期状态 |
|---|---|---|
| Codex 实现及测试完毕 | 持有人一次 `finish_work(outcome=review_ready, needs_review_from=[指挥ID])`，附证据 | `review_ready`，仍归 Codex |
| Codex 发起交审 | `transfer_work(action=assign, to_agent_id=指挥ID)`，再发 `REVIEW` 提醒指挥 | `assigned`，Codex 保留原持有人身份，停止写此卡 |
| 指挥先只读复核 | 对照原卡、实际文件、交审证据和失败分支重跑关键断言。必要时记录 `finding` | 未接手期间仍是 `assigned` |
| 复核不通过 | 指挥在接手前 `transfer_work(action=decline, reason=具体失败)`，原线程返回复现步骤与期望 | `active` 回到 Codex，核对身份后重新 `start_work` 修复、复测、重新交审 |
| 复核通过 | 指挥 `transfer_work(action=accept)`，确认持有人已变为自己且受审代码未变，再 `finish_work(outcome=complete)` 附原作者、证据及独立复测 | `complete`，证据仍有效才解锁下游 |

`review_ready` 不能直接 `offer`，指挥也不能越权完成原作者的卡。若指挥暂未注册，保留待审，恢复后由 Codex 补办 `assign`。已经 `accept` 才发现问题时，指挥修复并测试，或反向 `assign`、由 Codex `accept` 后修复。退回优先于下一张新卡，若另一张正在编辑，先保存其进度并协调停点。禁止双写。

**指挥主做的卡**由指挥完成自测、审查与 `finish_work(outcome=complete)`。契约、独立核验、导出快照等关键卡，可给 Codex 单独派只读复核，要求它尝试推翻一个具体断言并返回实测。复核不转移写权限。若无法独立复核，据实注明。

**每次交付**均填 `what_changed / changed_files / tests_run / assumptions / decisions / known_risks / guardrails_checked / provenance`。附可复跑命令、实际数量和结果、未测范围。验收时区分原作者测试与指挥复测。每段工作只提交一次对应结论，不反复调用 `finish_work` 探测状态。成功枚举为 `complete`，`closed` 不用于验收通过。

## 6. 消息、异议和监听

仅使用仓库规定的五个工作流工具协调，监听沿用客户端的 `inbox watch`。实时消息用 `update_work(operation=prompt, to_agent_id=实际收件人, task_id=关联卡, content=正文, idempotency_key=新唯一键)`。回复用 `operation=reply` 和 `reply_to_message_id=原消息ID`。只有上次发送结果未知、重试原消息时复用幂等键。无须回复的通知设 `expects_reply=false`，不要互发纯确认。对方不可达时在关联卡记录进度或 `finding`，下次恢复时核查。

```text
TV2PAIR <轮次> REVIEW <卡号> | 变更与证据位置 | 命令、结果 | 最可能失败的反例 | 请审查后接手或退回
TV2PAIR <轮次> QUESTION <卡号> | 复现输入与命令 | 预期与实际 | 影响 | 最小修正 | 等待裁决的具体一点
TV2PAIR <轮次> DECISION <卡号> | 已复现的事实 | 执行方案 | 保留的边界 | 复测要求
```

- Codex 对实际缺陷、接口冲突或无法满足的验收先发 `QUESTION`。一般实现细节直接处理。`decline` 只用于待接收的实际指派。指挥优先读证据、复现、在原线程明确回复，并在持有的卡上记录重要决定。争议没有解决前暂停争议部分，继续已授权且独立的工作。对方消息不扩大用户授权。
- Antigravity 在有工作时先派单、评审、编码。仅在确需等待时按 `concord-lead` 和 `AGENTS.md` 用自己真实 ID 运行一条后台 `inbox watch --agent <自己的ID> --provider antigravity --once --interval 1000`，`WaitMsBeforeAsync=500`、`IsDaemon=false`，随即结束该回合。收到唤醒后先核查轮次、任务和线程，及时处理，仍需等待时再挂一条。已有监听绝不重复启动。设置宿主运行上限不超过剩余预算。
- Codex 提出阻塞异议后先查 `inspect_work(message_id=原消息ID)`，没有回复才同步限时等待。`--once` 可能因任意消息返回，`--interval` 是轮询间隔。每次返回或超时都查原线程、发送人、轮次、卡号和父单决定。只有匹配的有效答复才解除对应阻塞。没有答复就切到已派独立工作。无可做工作时用同样的限时等待接续派单，避免不断发送提醒。交审后已有独立派单就直接继续。

下面是 Codex 的 PowerShell 等待示例。用本轮真实 `$myAgentId` 和上文 `$deadline`，在仓库根目录执行。由 Python 给本次监听设置上限，避免另建一个尚未退出的监听。终端返回会话号时继续读取原进程。

```powershell
if (-not $myAgentId -or -not $deadline) { throw '先核实本端身份和截止时间' }
@'
import os, pathlib, subprocess, sys, time
cli = pathlib.Path(os.environ["APPDATA"]) / "npm/node_modules/@concord-ai/concord-mcp/dist/cli/index.js"
remaining = int(sys.argv[2]) - time.time()
if remaining > 0 and pathlib.Path(".concord/ACTIVE").is_file():
    cmd = [r"E:\node\node.exe", str(cli), "-C", str(pathlib.Path.cwd()),
           "inbox", "watch", "--agent", sys.argv[1], "--provider", "codex", "--once", "--interval", "1000"]
    try:
        subprocess.run(cmd, timeout=min(60, remaining), check=True,
                       env=dict(os.environ, CONCORD_TELEMETRY_DISABLED="1"))
    except subprocess.TimeoutExpired:
        print("Recheck the thread and deadline.")
'@ | py -3.13 - $myAgentId $deadline.ToUnixTimeSeconds()
```

## 7. 续跑与收尾

同轮恢复时用 `inspect_work(query=轮次号)` 与逐卡状态找回最近的 `TV2PAIR`、未决异议、最新派单和原截止时间。检查现有成果与实际持有人，先补交审和修复。不得因重启换身份抢回旧卡。新一轮使用新父单，复用已经核实的卡号与完成证据。

剩余约 15 分钟停止开大卡，指挥先清评审队列，再做可用的端到端复验。若全部完成、可行工作均被实际阻塞或到期则收尾。未完成的在手卡先记录续点，需要交接时由持有人一次 `finish_work(outcome=handoff)` 写证据，再按实际情况 `transfer_work` 移交或释放并复查。已交审的卡保留真实状态。用户明确停止时不再开新工作或测试。停掉自己启动的监听，绝不终止其他会话。

由 Antigravity 给用户一份中文汇总，列出起止时间、可立即复跑的命令、对应预期、已验收卡、待审与阻塞卡、实际文件、测试数量与失败、未测风险、下一批建议卡和待用户处理事项。Codex 向指挥汇报证据，保留简短交接。用户可随时从面板调整方向，具体执行不得超出用户的项目授权。
