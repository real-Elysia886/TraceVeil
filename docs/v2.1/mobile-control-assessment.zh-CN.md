# Orca 手机控制与会话复用评估

评估日期为 2026-12-17。能力结论依据 Orca 官方文档和公开仓库。本机检查未在 `PATH` 中发现 `orca` 或 `agy` 命令，因此本次没有安装、配对或控制真实 Agent 会话。移动端和远程服务仍在迭代，落地前需要在合成项目中验证。

## 结论

Orca Mobile 已经覆盖了本项目最难自行补齐的手机远控能力，包括配对桌面宿主、查看和继续受支持的 Agent 会话、查看终端以及发送输入。建议先用 Orca 管理手机端的 Codex CLI / Antigravity CLI 会话，保留 Concord 启动台管理 TraceVeil 任务轮次、版本标记、角色、验收和双方协商消息。

暂不把 Orca 的移动端界面直接复制进启动台。MIT 许可允许复用和修改 Orca 代码，但复制页面本身不会带来主机配对、身份验证、设备授权撤销、Agent 进程管理、终端流或会话恢复。公开仓库提供 Relay 代码，托管 Relay 的部署和运维仍在私有仓库管理。把整套能力引入就相当于在本项目中长期维护一份 Orca 宿主和移动端实现，并决定如何供应中继服务。

## Orca 如何远程控制

- Orca 桌面端负责管理工作区、Agent 标签页、终端和会话进程。Orca Mobile 与桌面宿主配对后可远程连接，手机不会直接连接当前 Concord 启动台。
- 官方移动端支持查看活跃 Agent、阅读和回复聊天、查看终端输出、输入终端命令、查看文件和 Git 状态，以及恢复近期会话。部分受支持 Agent 也能通过 Orca 自己的移动聊天界面交互。
- 配对可由桌面端显示二维码或使用 Orca Relay 建立。使用 Relay 跨网时，桌面宿主和手机分别主动连接 Relay 的 WebSocket，由 Relay 转发双方的数据帧，因此不需要把这台电脑的入站端口公开给手机。使用 Relay 会让数据经 Orca 的中继基础设施转发。设备授权保存在主机端，持续有效直至撤销。
- Orca Mobile 通过配对宿主操作已经由 Orca 管理的 Agent 进程。Agent 会话、聊天输入和终端操作都落在桌面宿主一侧，手机负责远程查看和发送操作。它不是让手机直连 Concord 启动台，也不是只有一个可独立工作的网页前端。
- Windows 电脑可以运行 Orca 桌面宿主并配对手机。Windows 上的 Remote Orca Server 服务安装方式目前未列为受支持方案，所以应先使用桌面宿主，不要为这次试用部署 Linux 服务或公网入口。桌面宿主需要保持运行，电脑需要保持唤醒。

## 复用“已有对话”的边界

Orca 的 Session History 会扫描受支持 CLI 保存在磁盘上的会话记录。选择一条记录后，Orca 会在原工作目录启动恢复命令，并沿用该会话 ID。这能延续同一条 CLI 会话记录，但恢复方式是启动一个受 Orca 管理的新终端进程，不是把手机附着到仍打开的 Codex Desktop 或 Antigravity IDE 窗口。

Codex CLI 与 Google Antigravity CLI 在官方支持列表中。Antigravity IDE 或 Antigravity 2.0 的会话需要单独验证从本地历史导入或在 `agy` CLI 中继续时保留了哪些上下文。官方文档将 IDE 会话继续描述为 CLI 会话，因此不能假定原生 IDE 窗口、MCP、hooks、权限提示和 Concord 监听状态会自动原样延续。Agent 若没有把历史保存在受支持的本地目录中，Orca 也无法恢复它。

因此，Orca 比单纯向 Concord inbox 投递“继续任务”更接近用户说的复用已有对话。但它能复用的对象是受支持 CLI 的持久化会话，不保证发现或接管所有桌面 GUI 对话。

## 如何与 TraceVeil 启动台配合

可以让两个工具各自负责一层。

1. Concord 启动台创建 TraceVeil 的新轮次或下一版任务，确定双方本轮角色并写入 `.concord/ACTIVE`。
2. Orca 启动或恢复 Codex CLI / `agy` CLI 会话，并通过 Orca Mobile 在手机上查看、回复和输入。
3. Agent 仍通过 Concord MCP、收件监听和 hooks 协作。启动台继续显示任务轮次、角色和异议消息。
4. 结束任务后由启动台关闭 `.concord/ACTIVE`。Orca 配对继续存在，所以停用 Concord 不会撤销手机端对 Orca 主机的终端控制权限。

手机访问不应通过把现有服务从 `127.0.0.1` 改为监听所有网络接口实现。当前启动台没有设备配对和远程身份验证。即使采用 Orca，也应把它当作有终端权限的远控宿主，并把手机访问限制为本人设备。

## 建议的安全试跑

1. 在不含真实日志、凭据和生产密钥的合成仓库中安装 Orca 桌面端。
2. 先只配置 Codex CLI，确认工作目录、MCP、hooks、会话恢复和审批模式。然后单独测试 Antigravity CLI，确认 `agy` 命令路径和 Concord 门卫环境变量。
3. 分别从 Session History 恢复 Codex 与 Antigravity 会话，检查会话 ID、上下文、工作目录、MCP、hooks、文件权限和审批行为。不要把 GUI 会话能否恢复当作默认事实。
4. 将 Agent Permissions 设为 Manual，并核查自定义 Agent 参数没有覆盖手动审批。官方安全文档提示默认启动参数可能跳过权限提示。
5. 只配对本人手机。验证断线恢复和设备撤销，确认撤销后手机无法继续控制宿主。Orca 的设备许可需在对应主机撤销。
6. 试跑通过后再决定是否日常使用 Orca Mobile。保持 Concord 启动台为任务生命周期与角色的唯一管理入口，避免两个工具同时创建同一轮任务。

## 官方资料

- [Orca 仓库与 MIT 许可证](https://github.com/stablyai/orca)
- [Orca Mobile 与配对说明](https://orca.dev/docs/mobile)
- [Orca Relay 网络结构](https://github.com/stablyai/orca/blob/main/cloud/README.md)
- [Session History](https://orca.dev/docs/agents/session-history)
- [支持的 Agent](https://orca.dev/docs/agents/supported)
- [Agent 权限](https://orca.dev/docs/agent-permissions)
- [Remote Orca Servers 与 Windows 支持边界](https://orca.dev/docs/remote-servers)
