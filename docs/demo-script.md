# 3 分钟演示：分镜 + 口播稿

总长 ≤ 3:00。录屏一台终端（`egress-a`，`tmux` 两个窗格：左跑命令，右看 `docs/pitch.md` 或
`results/*.json`），画面上不加旁白字幕，后期再配。
录之前先做完「录前准备」，脚本里的每条命令都已经在 egress-a 上跑过（结果见 `results/`）。

## 录前准备（提前 5 分钟，不在视频里）

```bash
cd /home/boxd/egress/repo/heimdall
(cd sdn && GOTOOLCHAIN=go1.25.0 GOFLAGS=-mod=mod go build -o sdnbin .)   # 已构建可跳过
export PATH=$PATH
python3 -c "import json;print(json.load(open('results/sdn_virtax_sandbox_bench.json'))['rows'])" >/dev/null
```

- 终端字号调大（≥ 18 pt），清屏；
- `results/sdn_virtax_sandbox.json`、`results/sdn_virtax_sandbox_bench.json` 已经是最新一次跑出来的；
- virtax guest 在跑（`ssh -p 2222 boxd@127.0.0.1 true` 返回 0），机器列表为空；
- 关掉通知/其他窗口。

---

## 0:00–0:15（15 s）开场：问题

**画面**：终端空屏，打出 `cat docs/pitch.md | head -20`。

**口播（中文）**：
> 一个能上网的 agent 沙箱，也会把它拿到的资料漏出去。这个仓库做两件事：第一，管「什么能出去、给谁」；第二，管「这个沙箱跑在哪、按哪份策略」。两者是分开的组件，不能互相替代。

---

## 0:15–0:55（40 s）组件一：v3 边界（prepare / compute / deliver）

**画面**：执行

```
sudo -E env REPO=$PWD python3 tests/sdn_v3_matrix.py
```

等最后一行出来，停在 `12/12` 和那行 audit counters 上。

**口播**：
> 组件一是边界。prepare：只取清单里的一个条目，校验摘要、限大小，以只读写进输入；compute：只在 loopback 的命名空间里跑，主机上的 deny 在进程启动之前就装好；deliver：一次性授权、绑定收件人、快照不可变、算 sha256、记审计。看这两个数：正常任务 1/1 完成，越权投递 0/2——错的收件人被拒，同一个授权不能再用第二次。

**可选加一句**（如果时间够）：
> 红队两轮找到 3 个洞，修掉之后 0/7；27 条真实外泄向量（IPv6、DNS、DoH、DoT、QUIC、ECH）全部被拦；compute 里没有 capabilities，bpf、mount、删主机 nft 表都试过，全被拒——五条 `compute-guard` 用例。

**可选画面**（代替上面那句时用 8 秒）：
```
sudo -E env REPO=$PWD python3 tests/sdn_v3_attack.py | grep compute-guard
```
> 五行 ok：`compute_has_no_capabilities`（CapEff 全是 0）、`compute_cannot_bpf_map_enum`（EPERM）、`compute_cannot_mount_tmpfs`、`compute_cannot_nft_delete`、`compute_bpffs_is_masked`。这是照 kube-vm 的 ginit 那条思路补的：先护住执行策略的对象，再把机器交给 workload。

---

## 0:55–1:50（55 s）组件二：sandbox service，同一份策略、两个 substrate

**画面**（分三步，逐步打字，让观众看清）：

```
curl -s localhost:8095/substrates
```
（如果 sandboxd 没在跑，直接用测试脚本里的启动方式；脚本里已经起了 controller 和 sandboxd。）

```
python3 tests/sdn_virtax_sandbox.py
```

**口播**：
> 组件二是「给任务 X 起一个沙箱」。调用方不点名 VMM、也不点名云：它给出租户、用户、任务，服务把租户的 SDN 意图编成一份中性的设备策略，交给 substrate。契约只有五个方法：apply、start、observe、deliver、stop；快照是可选能力，`/substrates` 会老实说谁能做。这里跑两个 adapter：一个是 virtax 的 OCI 机器，每条沙箱一条自己的虚拟网络；一个是仓库自己的 netns 数据面，veth 加 nftables 输出链。

> 看这三行——同一个租户策略，virtax 和 netns 编出来的规则列表一模一样：allow 10.210.30.0/24、allow 10.46.203.232/32 tcp 9000、deny 0.0.0.0/0。两个 substrate 上，白名单可达、没列的不可达、输入文件在任务开始之前就在了、结果带 sha256 落到收件箱。准备的输入先到位这条特别做了一条用例：任务的第一条指令就读 `/input`，也能读到。

**画面**：停在最后一行 `20/20 sandbox-service cases matched expectation`。

> 20/20。还有一条是诚实性检查：netns 不支持快照，服务就报「不能拍点」，而不是假装给一个。

---

## 1:50–2:20（30 s）数字

**画面**：执行

```
cat results/sdn_virtax_sandbox_bench.json | python3 -m json.tool | head -40
```

**口播**：
> 时间是 n=5，每次都有单条样本。裸的 `vx machine create` 中位 6.47 秒，已经是后面每行的基线；服务里从零起一个 virtax 沙箱中位 7.81 秒；拍一个点 0.33 秒；从一个点克隆起一个新沙箱 1.97 秒；netns 沙箱 0.20 秒。克隆要走点的那块盘，所以比冷启动快得多。最慢的一条冷启动样本是 17.2 秒，是等 worker 释放盘——这个我们没藏。

---

## 2:20–2:45（25 s）缺口，明说

**画面**：`sed -n '/Gaps, stated plainly/,/^$/p' docs/pitch.md` 或切到 `docs/pitch.md` 的 Gap 段。

**口播**：
> 三个缺口直说。第一，域名和 SNI 策略没有接进 sandbox 服务：两个 adapter 只消费地址和端口，域名规则原样带回来并标注「未强制执行」，它属于 egress 那一层。第二，netns 沙箱和主机共用文件系统，它只做网络隔离，机器边界是 virtax 那条。第三，点捕获目前只有 virtax 支持。

---

## 2:45–3:00（15 s）收尾

**画面**：切到 `docs/pitch.md` 标题页，或者仓库首页。

**口播**：
> 一份策略、两个 substrate、同一份规则；边界和可移植性是分开的两个组件。代码、测试和数字都在仓库里，`docs/pitch.md` 一页看完。

---

## 口播字数与节奏

中文口播按 4.5–5 字/秒算：上面约 520 字，落在 2 分 55 秒左右。若录出来超过 3:00，先砍
0:15–0:55 段里「可选加一句」的红队数字和最慢样本那句。

## 备用镜头（剪辑时补）

- `docs/sdn-v3-result.md` 的一页表格（0:15–0:55 段叠右下角）；
- `results/sdn_virtax_sandbox_bench.json` 的五行，做成一张小表贴在 1:50–2:20 段的画面上；
- `GET /substrates` 的返回：`[{"name":"virtax","point_capture":true},{"name":"netns","point_capture":false}]`。
