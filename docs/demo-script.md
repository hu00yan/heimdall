# 3 分钟演示：分镜 + 口播稿

总长 ≤ 3:00。整场只跑一个命令：`sudo bash scripts/demo.sh`（在 `egress-a`、仓库根目录）。
脚本自己建两个二进制、自己起停 controller / agent / sandboxd，约 20 秒跑完四段，最后打一张
summary 表；下面每个时间段对应它的一个输出段。录屏一台终端（字号 ≥ 18 pt，清屏），画面上
不加旁白字幕，后期再配。

## 录前准备（提前 5 分钟，不在视频里）

```bash
cd /home/boxd/egress/repo/heimdall
git pull --ff-only          # 录的必须是 main 头
sudo bash scripts/demo.sh   # 先空跑一遍：确认四段全 ok，并让二进制提前编好
```

- virtax guest 在跑（`ssh -p 2222 boxd@127.0.0.1 true` 返回 0）——demo 本身不碰它，只有最后
  口播里的 20/20 那条数字来自它；
- 关掉通知和其他窗口。脚本会先 `pkill -x sdnbin` 并清 `/tmp/sdn_demo_*.log`，不用手动清。

---

## 0:00–0:20（20 s）开场：问题

**画面**：终端里打 `cat docs/pitch.md | head -20`。

**口播（中文）**：
> 一个能上网的 agent 沙箱，也会把它拿到的资料漏出去。这个仓库叫 heimdall，做两件事：第一，管「什么能出去、给谁」，一个 prepare / compute / deliver 的边界；第二，管「这个沙箱跑在哪、按哪份策略」，一个不挑 substrate 的沙箱服务。下面一个命令跑完，四段，对应四个最强的主张。

---

## 0:20–0:55（35 s）第一段：策略下发延迟

**画面**：输入并回车

```
sudo bash scripts/demo.sh
```

等 `1/4` 段打印完，停在那一行：

```
policy install latency (24 endpoints, 20 toggles, nftables): PUT p50 48.4 ms, p99 69.2 ms ...
```

**口播**：
> 第一段是策略下发延迟。租户意图 PUT 进 controller，控制器编译成中性设备策略，推给节点 agent，agent 装进 nftables。24 个端点、20 次规则翻转，PUT 往返中位 48 毫秒、p99 69 毫秒，agent 自己报的 apply 是 51 毫秒。240 端点、两个节点的那组数字也在仓库里：nftables p50 82.5 毫秒，eBPF 参考后端 94.9 毫秒。

---

## 0:55–1:30（35 s）第二段：每个沙箱自己的 egressd

**画面**：停在 `2/4` 段，能看见这几行：

```
ok   allowed_domain_reachable: ok:HTTP/1.0 200 OK
ok   unlisted_port_on_allowed_domain_refused: fail:IndexError
ok   unlisted_domain_refused: fail:gaierror
ok   l4_allow_decision_recorded: ['dns+port_binding', 'port_not_allowlisted']
...
9/9 domain-allowlist cases matched expectation
```

**口播**：
> 第二段是出网白名单。意图里写的是一条域名规则：`allowed.lab.test:9000`。netns 沙箱跑在自己
> 的 egressd 后面：沙箱里的 DNS 由它来答，允许的名字解析到绑定地址，HTTP Host / TLS SNI 必须和
> DNS 绑定对得上；9000 放行，同一个主机上没列的 9001 被拒，原因是 `port_not_allowlisted`；没列
> 的名字根本不解析，`not_allowlisted`。每一次允许和拒绝都留了 decision，没有静默超时。9/9。

---

## 1:30–2:05（35 s）第三段：租户之间不默认互通

**画面**：停在 `3/4` 段最后一行：

```
12/12 scope checks passed
```

**口播**：
> 第三段是隔离。同一个租户的不同 session 之间没有默认可达路径，跨租户完全隔开，主机的 deny
> 规则里没有任何给 session 的 accept 口子。controller 被重启也不会把正在跑的私有 session 打开
> 或拆掉：重启后重新加载目录、重新推策略，agent 重新确认。12/12。

---

## 2:05–2:35（30 s）第四段：compute 里没有权限

**画面**：停在 `4/4` 段：

```
ok   [compute-guard] compute_has_no_capabilities: 0000000000000000 (capability)
ok   [compute-guard] compute_cannot_bpf_map_enum: blocked (capability)
ok   [compute-guard] compute_cannot_mount_tmpfs: blocked (capability)
ok   [compute-guard] compute_cannot_nft_delete: blocked (capability)
ok   [compute-guard] compute_bpffs_is_masked:  (capability)
25/26 attack cases matched expectation (3 known gaps recorded)
```

**口播**：
> 第四段是 compute 进程本身。它在自己的 mount namespace 里、非特权、没有 capabilities：
> CapEff 全零，BPF map 建不了（EPERM），tmpfs 挂不上，主机那张 nft 表删不掉，`/sys/fs/bpf`
> 和 debugfs 被遮住。整个攻击套件 25/26 命中，3 个缺口在 JSON 里标着 `gap: true`，没藏。

---

## 2:35–2:55（20 s）其余数字

**画面**：停在 summary 表（脚本最后打的那五行），或者切到 `docs/pitch.md` 的数字表。

**口播**：
> summary 一张表。另外几个数字在仓库里：sandbox 服务两个 substrate 20/20、同一份策略在
> virtax 和 netns 上编成同一张规则表；SNI/Host 绕过矩阵 25/25，含两条 DNS 隧道探针；红队
> 队列 16/16 全拦，红队两轮找到三个洞，修完 0/7。

---

## 2:55–3:00（5 s）收尾

**画面**：`docs/pitch.md` 标题，或仓库首页。

**口播**：
> 代码、测试、数字都在仓库里，`docs/pitch.md` 一页看完。

---

## 缺口，如果时间够再补一句（来自 `docs/pitch.md`）

> 直说三个缺口：netns 不隔离文件系统，主机 `/proc` 还看得见，机器边界要靠 virtax；域名策略在
> virtax 上只带规则不强制执行，那是 egress 跳的事；允许清单里的主机内部跑隧道，我们不管载荷。

## 口播字数与节奏

中文口播按 4.5–5 字/秒算：上面约 500 字，落在 2 分 50 秒左右。若录出来超过 3:00，先砍
「其余数字」段的红队数字和「缺口」那句。

## 备用镜头（剪辑时补）

- `results/demo_policy_latency.json` 的 20 个样本（第一段叠右下角）；
- `results/sdn_sbx_domain.json` 的 decision 列表（第二段）；
- `docs/redteam-queue.md` 的 16/16 表（最后 20 秒）。
