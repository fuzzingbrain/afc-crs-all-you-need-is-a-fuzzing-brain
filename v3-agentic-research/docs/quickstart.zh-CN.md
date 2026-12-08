# FBv3 快速上手

FBv3 接收 C/C++ 源码库，自动集成构建、生成并检查 fuzz harness、运行漏洞分析，最后保存可复查的报告和复现材料。Windows、macOS 和 Linux 都可以使用同一套 Docker toolbox。

先安装 Docker Desktop，或 Linux 上的 Docker Engine 和 Compose v2。Windows/macOS 请使用 Linux containers，并给 Docker 分配至少 8 GiB 内存。首次安装需要下载工具链镜像。代理分析需要 Claude 或 ChatGPT 订阅，登录其中一个即可。

从仓库根目录进入 `v3-agentic-research/`，macOS/Linux 执行：

```bash
./fbv3.sh setup
./fbv3.sh login codex
./fbv3.sh doctor --smoke
./fbv3.sh scan https://github.com/zserge/jsmn.git --budget 20 -o runs/jsmn
./fbv3.sh view runs/jsmn --report
./fbv3.sh view runs/jsmn --html
```

Windows PowerShell 使用相同参数：

```powershell
.\fbv3.ps1 setup
.\fbv3.ps1 login codex
.\fbv3.ps1 doctor --smoke
.\fbv3.ps1 scan https://github.com/zserge/jsmn.git --budget 20 -o .\runs\jsmn
.\fbv3.ps1 view .\runs\jsmn --report
```

也可以把 Git URL 换成当前工作区里的源码目录。`--revision` 可以指定分支、tag 或 commit；每次运行都会保留源码版本信息。`--budget` 是整个任务的分钟数，`--duration` 是每个目标的 fuzzing 秒数。时间用完会保存已有结果。已有宿主机登录文件时，可使用 `import-login codex` 或 `import-login claude`。

## 看报告和完成验证

`runs/jsmn/report.html` 可以直接用浏览器离线打开。没有发现崩溃也是有效结果。发现崩溃后，用 `findings` 查看具体阻塞项，再完成 triage：

```bash
./fbv3.sh findings runs/jsmn
./fbv3.sh triage runs/jsmn --budget 20
./fbv3.sh export runs/jsmn -o jsmn-reports.tar.gz
./fbv3.sh verify-bundle jsmn-reports.tar.gz
./fbv3.sh verify-report jsmn-reports.tar.gz
```

需要分享一个已经满足提交条件的 finding 时，使用 `export RUN --finding FINDING_ID --require-reportable`。接收方可用 `reproduce ARCHIVE --finding FINDING_ID` 在 Docker 中重新构建、执行并核对故障。实际输入、源码快照、构建文件、完整日志、历史报告和 SHA-256 清单都会随对应证据包保留。FBv3 不会自动向上游发帖。

## 继续运行和处理反馈

```bash
./fbv3.sh runs
./fbv3.sh dashboard runs
./fbv3.sh watch runs/jsmn
./fbv3.sh resume runs/jsmn --budget 20
./fbv3.sh collect-crashes runs/jsmn --budget 20
./fbv3.sh recover runs/jsmn
```

`recover` 用于恢复已经退出或被中断的运行；它会拒绝接管仍然活跃的任务。`cancel RUN` 可从另一个终端请求正常停止。维护者回复可以用 `feedback RUN FINDING_ID --track-url URL` 关联，再运行 `sync-feedback RUN --budget 20 --retriage`。新回复和修改过的回复会重新打开待验证项；旧报告和复现文件会保留。

完整选项见 [跨平台安装与工作区](portable.md)、[上游验证和反馈流程](upstream-policy.md)、[测试说明](testing.md)。实际扫描输出、漏洞材料、登录文件和导出包应留在独立工作区或忽略目录中。
