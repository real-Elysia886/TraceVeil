# V2.1 · Antigravity 指挥，Codex 独立验收

本轮只用[计划](../TraceVeil-v2.1-plan.zh-CN.md)、[双端任务卡](tasks.zh-CN.md)、本文和本机 AGENTS.md。面板与 concord-lead 提供身份、简报和消息通道。V2.1 的 I 卡由 Codex 验收，旧版 V2 的反向交审、自由领卡和自验收规则停用。用户最新指令优先。本文不授权启动新一轮。

## 1. 权责

| 角色 | 独立职责 | 禁止越权的边界 |
|---|---|---|
| Antigravity | 唯一指挥。决定架构、创意、接口、优先级、实施路线和返工，亲自写产品、集成、实现者测试和交付材料。向用户汇总 | 不能代 Codex 写独立预期、改测试掩盖失败、验收自己的实现或把未测说成通过 |
| Codex | 先独立写 T 的修前测试、手写预期和反例，后对同组 I 的真实产物复测，独立决定 PASS、FAIL、BLOCKED。可编写测试、夹具、验收脚本和回执 | 不改产品实现、不更改公开基准或评分门槛、不代指挥定方向。只接明确派单和明确指派给自己的验收 |
| 项目本人 | 解释作品、审阅设计、确认披露，决定对外发布、报名、联系、授权试用和正式冻结评测 | AI 不漏记辅助贡献、不代填用户、平台或外部回执 |

双方只使用本机已有客户端，不再派生代理。允许按验收目标跨文件和模块改动，认领范围用于协调。重叠先协商，单个文件同时只有一位写入者。Codex 可指出修复方向，Antigravity 对实现作决定。若对测试本身有异议，先复现并说明契约依据，Codex 记录测试修订和原失败后重跑。有争议的结论保持未通过。没有第二端时可以继续已满足前置的工作，不能互相冒名签收。

## 2. 启动与恢复

1. 仅按用户在启动台激活的 **TraceVeil V2.1** 父单工作。先确认 `.concord/ACTIVE`，只提取 taskId、activatedAt、title。不要输出整个文件。各自只读本轮自己的 `.concord/ANTIGRAVITY_BRIEF.md` 或 `.concord/CODEX_BRIEF.md`。核对目录、任务号与简报一致。父任务归 human:launcher，不抢、不关闭。旧 V2 卡和旧父单不续用。发现标记仍是上一轮时停止本轮写入并说明。
2. `inspect_work` 看父单、工作区、真实会话身份、现有 V21 卡和未接手指派。新一轮从面板的 activatedAt 加 4 小时，同轮重启或压缩不重置时间。用户给的截止时间优先。每次领取、交审、签收、唤醒先复查标记、轮次、最新用户决定和剩余时间。已切轮或结束时停止旧轮的动作。
3. 读取工作区 Git 状态和现有改动，保留未提交内容。核对 `artifacts/reviews/v2-20261217/README.md`，若缺失依卡片重建合成输入。仅使用受控合成数据、临时目录和本地工具。不得读取真实日志、会话存档、密钥和系统剪贴板。禁止更改全局环境、破坏用户工作、自动提交推送、发布、代发消息和运行正式冻结评测。

```powershell
if (-not (Test-Path -LiteralPath '.concord/ACTIVE' -PathType Leaf)) { throw '未激活' }
$round = Get-Content -Raw -Encoding UTF8 -LiteralPath '.concord/ACTIVE' |
    ConvertFrom-Json | Select-Object taskId,activatedAt,title
if (-not $round.taskId -or -not $round.activatedAt -or $round.title -notmatch 'V2\.1') { throw '不是本轮 V2.1' }
$deadline = ([DateTimeOffset]$round.activatedAt).AddHours(4)
$round.taskId
$deadline.ToLocalTime().ToString('o')
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:PYTHONPATH = Join-Path $PWD 'src'
py -3.13 scripts/v21_tasks.py check
py -3.13 scripts/test_v21_tasks.py -q
```

4. 先恢复尚未解决的验收。新轮首次登记时，指挥用 `start_work` 创建小型协调卡 `V21-LEAD-<本轮父单ID>`，指定 `parent_task_id` 与独立调度模块。卡只记录派单、里程碑和交接，不占用产品模块，不计入 60 卡。指挥随后在父单用 `update_work(operation=record, kind=finding)` 记录首份派单，协调卡记副本。Codex 在线再发实时通知，不必空等。指挥负责运行基线全量测试，与读代码、拟定接口并行。第一张 I 卡必须等对应 T 的实测回执。
5. 若当前会话身份变化，复查原任务归属。既有卡保留原父子关系，续点记录新轮次号。由真实持有人移交或释放，无法接手则保留阻塞并推进其他明确工作。不得强抢、借用旧身份或用 `start_work` 探测状态。启动台存在并不代表对方已上线。

## 3. 首轮怎么连续推进

```text
TV21 <父单ID> DISPATCH 01 lead=<实际ID> to=<本轮唯一Codex或实际ID> until=<带时区截止时间>
先 V21-01-01-T，再 V21-01-02-T。第一张操作真实 Tk 控件，证明改问题后实际复制了什么，用内存剪贴板。第二张对照同一行和两行 504/200，手写两组答案。分别记录修前证据。I 卡交验时优先验收，验完回到未完成的 T。
```

- 首轮若不是从零开始，按照最新证据替换上面编号。派单给角色只限本轮唯一执行端，发现多个客户端必须绑定实际 ID。每单最多两张未开始的 T。续派明确保留未开工项和在做项，按序号去重。下达测试时附卡号、交付目标、边界、预期失败和非目标，不能要求测试复用产品结论。
- **第 0—20 分钟**　指挥先派单、完成基线检查、看真实窗口路径。Codex 从空窗口复现。基线与修前用例必须区分，既有产品失败如实登记。
- **第 20—100 分钟**　有了 01-01-T，指挥做 01-01-I，Codex 准备 01-02-T。若窗口环境不可用，记录 BLOCKED，先做其他卡。
- **第 100—225 分钟**　Codex 优先验收待审 I。指挥并行推进已经有 T 的下一组，返工优先。队列不足时补派 01-03-T、01-04-T，再派 01-05-T、01-06-T 等就绪卡。顺序可按证据调整，无须等待时段结束。务求完成可重放的整组，不能为了数量跳过复核。
- **最后 15 分钟**　不再开大卡，清退回和待验队列，留足全量测试时间。预算是上限，不靠睡眠凑时长。无可做工作且确有阻塞时双方交接。用户叫停就停止新增工作。宿主退出不会被提示词自动重启。

### 只读排程

```powershell
py -3.13 scripts/v21_tasks.py show V21-01-01-T
py -3.13 scripts/v21_tasks.py show V21-01-01-I
py -3.13 scripts/v21_tasks.py ready --role codex --approved V21-01-01-T V21-01-02-T
py -3.13 scripts/v21_tasks.py ready --role antigravity --done V21-01-01-T
py -3.13 scripts/v21_tasks.py ready --role codex --done V21-01-01-T --review V21-01-01-I --approved V21-01-02-T --json
```

上面是示例状态。`--done` 传全部有效 T 与已独立签收 I，须包含所有祖先。`--review` 只传已指派给本端、证据完整的待验 I，优先于普通测试授权。`--busy` 为其他占用或交审途中，`--blocked` 为阻塞或证据失效，互斥且空组省略。没有 `--approved` 时仅供预览，Codex 不得由此自行领卡。只读工具不连接 Concord、也不检查真实角色及哈希。卡片已失效时撤掉它及所有依赖它的完成状态，核实修订或按规则重开。

## 4. 每一组如何防止自验收

| 顺序 | 谁做 | 实际动作与退出条件 |
|---|---|---|
| 1 · T | Codex | 查前置、派单和重叠，编辑前用 `start_work` 认领完整 T 卡，登记测试模块。先写正确答案和反例，保留修前失败与正常对照。新功能缺失须能证明测试将真正区分错误实现，已有功能先找相邻变体 |
| 2 · T 完成 | Codex | `finish_work(outcome=complete)` 仅关闭测试准备。发送 `TEST_READY`，带预期、实际、命令、路径和测试摘要。T 没有运行证据不得完成。不得把修前预期失败写成产品通过 |
| 3 · I 实现 | Antigravity | 同组 T 已完成后再认领 I，独立确定路线，修改产品、自测、修回归、整理候选。不要改 Codex 的验收断言。交审前先记录变更和可复现指纹 |
| 4 · I 交审 | Antigravity | `finish_work(outcome=review_ready, needs_review_from=[Codex真实ID])`，再 `transfer_work(action=assign, to_agent_id=Codex真实ID)`，发 `REVIEW` 并停止改动该候选。对方未注册时保留待审，不得自结 |
| 5 · I 实审 | Codex | 只读检查 `assigned` 的 I 和原交付证据，不能先 `start_work(I)`，它可能自动接手。独立跑旧失败、正常相邻例、至少一个新增变体、定向和必要全量回归。只要可行就验真实入口。核对前后指纹 |
| 6 · 失败或阻塞 | Codex | 接手前记录 `finding`，用 `transfer_work(action=decline, reason=复现或阻塞原因)`，复查原持有人恢复 active。发 `FAIL` 或 `BLOCKED`，说明复现与预期，待指挥修复重提。同样失败两轮时缩小案例并重查契约 |
| 7 · 通过 | Codex | 独立确认无冲突后 `transfer_work(action=accept)`，再查持有人确实是自己、版本正常、候选未变。仅此时 `finish_work(outcome=complete)`，附 PASS 与实测证据，通知指挥后才解锁下一组 |

这是本机 Concord 0.29.0 的交接顺序。所有版本化操作前 `inspect_work(task_id=…)` 取最新 `task.version` 作 `expected_version`，操作后重新确认 `status / agentId / assignedAgentId`。每次持有期间只提交一次相应结果，禁止重复试写。没有指派时不能 decline。误接手或接手后变更时不得签发 PASS，反向 assign 给实现者再接手。若已关闭的卡有真实回归，按实际持有人使用 `transfer_work(action=reopen)`，不能把普通新一轮当作重开理由。

### 证据格式与候选隔离

```text
TV21 <轮次> <卡号> <TEST_READY / REVIEW / PASS / FAIL / BLOCKED>
实现者与独立验收者 | 代码/候选 SHA-256 | 测试及输入清单 SHA-256 | 版本与环境
修前命令及实际 | 修后命令、期望、实际、测试数与退出码 | 新反例 | 输出文件检查
未测项与风险 | 证据路径 | 下一步
```

- 每端一次只写一张卡。Codex 的修前红灯在独立测试目录或临时副本运行，避免污染其他卡的全量发现。验收时必须显式运行其断言，并将已修复回归纳入长期测试。不能用 expectedFailure、跳过、替身调控制器或“找到了测试文件”代替实际通过。
- 候选为独立临时副本或已验证不可变包。按受控相对路径、文件长度和逐文件 SHA-256 排序后计算清单摘要，包含必要的新增、未跟踪和未提交改动、测试及依赖，排除私密文件和协作记录。仅用 HEAD、Git diff 或 Concord 版本均不充分。双方对同一副本核对摘要，交审后不可改副本。新工作不得并写同一接口。无法隔离则串行。合并集成后重跑受影响断言，最终候选重验。
- 每张代码 I 跑定向、独立验收及 `py -3.13 -m unittest discover -s tests -q`。触及跨模块、打包或阶段完成，再跑 `py -3.13 scripts/ci_local.py`、对应 bench 与实际入口。材料卡按实际复现步骤重算或重放。缺实机、缺必要输入或零测试保持未验。每次 finish 填变更、文件、命令、假设、决定、风险、限制与证据来源。
- T 和 I 的验收材料用合成数据。禁止以私有数据做日志，禁止提前解冻。测试摘要保护原始预期，修订需保留旧结果和依据。任务通过只针对已确认的范围。对外宣传、技术发布条件和用户实际采用另行核查。

## 5. 续派、消息与结束

按 AGENTS.md 的五个工作流工具协调。`update_work(operation=prompt)` 指向真实收件人，回复用 `operation=reply` 和 `reply_to_message_id`，每次发送使用新 `idempotency_key`，仅重试未知发送结果时复用。无法直达时通过本轮父单 finding 或己方任务记录续点。忙时优先处理用户拍板、返工和待审，约每 25 分钟与换卡前记录当前进度、剩余时间、未跑项目和下一步。其他代理信息不扩大用户授权。

指挥只在确实没有可做工作时依照 AGENTS.md 和 concord-lead 启动一条属于自己的 `inbox watch --agent <实际ID> --provider antigravity --once --interval 1000` 后台监听，立即结束本回合。若已有监听不能重复创建。被唤醒先核对轮次并处理消息，仍空闲再续挂。Codex 发出阻塞异议后先查对应消息线程，仍无回复才同步限时等待。沿用 [V2 文档中仅限等待命令的 PowerShell 示例](../v2/dual.zh-CN.md) 的 `$myAgentId`、`$deadline` 和 60 秒进程上限，跳过该文所有旧派单及交审规则。监听返回任何消息都要核实轮次、卡号、回复线程与发送者，超时不能视为批准。有已派的独立工作就继续。监听不得跨越共同截止时间。

正常收尾先记录当前未完卡。仍持有的 active 卡如需移交，用 `finish_work(outcome=handoff)` 记录证据后再移交或释放并核实。待审卡保留真实状态，不能硬结。指挥完成协调卡只表示本轮已汇总。两端停掉本轮自己的监听。汇报起止时间、T 完成数、I 独立通过数、退回与待验卡号、可复现命令、风险与下一批派单。关闭启动台由用户操作。
