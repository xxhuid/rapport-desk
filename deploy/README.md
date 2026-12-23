# 部署：信令核心（阶段 2 任务 2.13 第一项）

本目录目前只覆盖 `docs/milestones.md` 2.13 的**第一项**：部署信令，让欧洲电脑和大陆电脑各挂一个 release 版被控端至少 24 小时，用日志判断两边能否稳定连上信令。

**部署结构**（ADR 0003 第 7 条，负责人 2026-12-11 确认）：

```
欧洲电脑 ──wss 443──────────────────────────→ 普通线路 VPS：Caddy + 信令核心（第 1–7 节）
大陆电脑 ──wss 443──→ 优化线路 VPS：入口（第 11 节）──→ 普通线路 VPS
          （备用：直连普通线路 VPS）
coturn（中继，以后部署）：优化线路 VPS（第 13 节）
```

- 信令核心只有一份，放在**普通线路 VPS**（欧洲连它实测 175 ms、0% 丢包；欧洲到优化线路 VPS 的 UDP 被掐断，TCP 未测）。
- 大陆经**优化线路 VPS 上的入口**（nginx 或 Caddy）转发到核心（大陆到优化线路实测晚高峰约 145 ms、1% 丢包；到普通线路 16–20%）。入口不保存任何状态，第 11 节**必做**。
- 两台 VPS 不要搞反：第 1–7 节在**普通线路 VPS** 上做，第 11 节在**优化线路 VPS** 上做。

**不在本次范围**（2.13 其余部分，以后再做）：完整的主机加固自动化（fail2ban、自动安全更新、chrony、SSH 只用密钥）、TURN 的 TLS 443（先用 5349）。见第 13.7 节。coturn 中继见第 13 节。

## 目录

| 文件 | 作用 |
|---|---|
| `signal/Dockerfile` | 信令镜像：多阶段构建（release 配置：LTO、strip、panic=abort），运行镜像无 shell，以 65532 用户运行 |
| `../.github/workflows/signal-image.yml` | GitHub Actions 自动构建信令镜像并推送到 `ghcr.io/xxhuid/rapport-signal`（`main` 有改动、打 `v*` 标签、手动触发时） |
| `signal/docker-compose.yml` | 信令 + Caddy 两个容器；信令镜像默认从 GHCR 拉取；只读根文件系统、去掉全部 capability |
| `signal/docker-compose.build.yml` | 可选：改为在 VPS 上本地构建信令镜像（第 5.3 节） |
| `signal/Caddyfile` | TLS 443、自动申请和续期证书；只转发 `/v1/ws` 和 `/healthz` |
| `signal/signal.toml` | 生产配置模板（邀请码注册、只信任本机 Caddy 的 `X-Forwarded-For`） |
| `signal/.env.example` | 域名、证书通知邮箱、状态目录、信令镜像标签 |
| `signal/backup.sh` | 可选，以后再配：信令数据库每日备份（本机保留 + 复制到另一台机器） |
| `entry/nginx-entry.conf.example` | 优化线路 VPS 上的入口反向代理，nginx 版（第 11.A 节，大陆电脑经它连核心） |
| `entry/Caddyfile`、`entry/docker-compose.yml`、`entry/.env.example` | 同一个入口的 Caddy 版（第 11.B 节，二选一）：自动证书，接受带或不带 `/rapport` 前缀的请求 |
| `turn/turnserver.conf.example` | coturn 配置模板（第 13 节）：共享密钥认证、配额、禁止中继到内网 |
| `turn/docker-compose.yml` | coturn 容器（优化线路 VPS，主机网络、只读根文件系统、去掉全部 capability） |
| `turn/sync-cert.sh` | 每日把入口的证书复制给 coturn，有变化时让它重新加载 |
| `tools/agent-log-stats.ps1` | 在 Windows 上统计被控端日志：能否连上、成功率、断线次数和每次时长 |
| `tools/Test-AgentLogStats.ps1`、`tools/testdata/` | 统计脚本的自测和样例日志 |

## 0. 需要你先告诉我 / 先准备的

文中用占位符代替，**仓库里不会写入你的域名、IP 或任何机密**（它们只出现在 VPS 上的 `.env`、`/srv/rapport/` 和你电脑上的 `agent.toml` 里）。

| 占位符 | 含义 | 状态 |
|---|---|---|
| `<域名>` | 信令核心的域名，指向**普通线路 VPS**；建议用已有域名下的子域名，如 `signal.example.com` | 你自己替换（仓库里不写真实域名） |
| `<VPS IP>` | **普通线路 VPS**（信令核心）的公网 IPv4 | 你自己知道即可 |
| `<入口域名>`、`<入口 IP>` | **优化线路 VPS** 上入口的域名和公网 IPv4，如 `cn.example.com`（第 11 节） | 你自己替换 |
| `<SSH 用户>` | 登录 VPS 的用户（root，或 `ubuntu` 等有 sudo 权限的用户） | 都可以，见第 1 节 |
| VPS 系统 | 本文按 **Ubuntu 22.04 / 24.04**（Debian 12 同样适用）写 | 已确认：Ubuntu |
| Docker | 是否已安装 | 没装按第 2 节装 |

准备工作：

1. **域名 A 记录** `<域名>` → `<VPS IP>`。如果用 Cloudflare 等 DNS，**只做 DNS 解析，不要开代理（橙色云朵关掉）**。暂时不要加 AAAA 记录（IPv6），除非确认 VPS 的 IPv6 可用。
2. VPS 服务商控制台的**安全组 / 防火墙**放行入站 **TCP 80、TCP 443**（80 只用于申请证书和跳转）和 SSH 端口。
3. 在你自己电脑上确认解析生效（PowerShell）：

   ```powershell
   Resolve-DnsName <域名>
   ```

## 1. 登录 VPS，开防火墙

以下命令都在 VPS 上执行。命令都已带 `sudo`：用 root 登录或用 `ubuntu` 等有 sudo 权限的用户登录都能照抄（root 执行 `sudo` 也没问题）。

```bash
ssh <SSH 用户>@<VPS IP>
sudo apt update && sudo apt install -y git ufw curl
sudo ufw allow OpenSSH        # 如果 SSH 不在 22 端口，改成 sudo ufw allow <端口>/tcp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable
sudo ufw status
```

说明：两个容器都用**主机网络**（`network_mode: host`），所以 ufw 规则照常生效（Docker 的"端口映射"会绕过 ufw，这里没用它）；信令只监听 `127.0.0.1:8080`，外网访问不到，只有本机 Caddy 能连。

## 2. 安装 Docker（已装可跳过）

```bash
curl -fsSL https://get.docker.com -o /tmp/get-docker.sh
sudo sh /tmp/get-docker.sh
sudo docker version
sudo docker compose version     # 需要 Compose v2
```

**按 VPS 配置**：信令镜像默认由 GitHub Actions 构建好，VPS 只需拉取（第 5 节），运行时信令 + Caddy 只占几十 MB 内存。

| 配置 | 建议 |
|---|---|
| 1 核 1 GB | 只用拉取镜像；**不要在本机构建**（Rust release + LTO 会内存不足或要一个多小时）。建议仍加 1–2 GB swap 作为余量 |
| 2 核 2 GB | 拉取镜像；实在需要本机构建时先加 2 GB swap |
| 2 核 4 GB | 拉取镜像；本机构建也可以（10–30 分钟） |

加 2 GB swap（内存小于 2 GB，或要在 2 GB 的机器上本机构建时）：

```bash
sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile
sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
```

## 3. 取代码，建状态目录

代码放 `/opt/rapport/src`（用里面的 compose 文件和配置模板；拉取镜像时不在 VPS 上编译）；**运行状态放 `/srv/rapport`**（配置、数据库、机密），和代码分开，`git` 操作不会碰到它们。

```bash
sudo git clone https://github.com/xxhuid/rapport-desk.git /opt/rapport/src
cd /opt/rapport/src/deploy/signal

sudo install -d -m 0755 /srv/rapport
sudo install -d -o 65532 -g 65532 -m 0700 /srv/rapport/data       # SQLite 数据库
sudo install -d -o 65532 -g 65532 -m 0500 /srv/rapport/secrets    # 机密文件
sudo cp signal.toml Caddyfile /srv/rapport/

sudo cp .env.example .env
sudo nano .env      # 填 RAPPORT_DOMAIN=<域名>、ACME_EMAIL=<你的邮箱>；RAPPORT_SIGNAL_TAG 保持 main
```

`65532` 是信令容器里运行用的用户编号（不是 root），数据目录和机密文件都归它所有。

## 4. 生成 TURN 密钥（机密）

即使现在还没有部署 coturn，信令也要求至少一把 TURN 密钥（用来签发中继凭证）。在 VPS 上生成，权限 `0400`，**不进仓库、不发给任何人**：

```bash
sudo sh -c 'umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d " \n" > /srv/rapport/secrets/turn_secret'
sudo chown 65532:65532 /srv/rapport/secrets/turn_secret
sudo chmod 0400 /srv/rapport/secrets/turn_secret
sudo ls -l /srv/rapport/secrets/      # 应显示 -r-------- 65532 65532
```

以后部署 coturn 时，coturn 的 `static-auth-secret` 用同一个文件的内容。

## 5. 拉取镜像并启动

### 5.1 第一次：把 GHCR 上的镜像设为公开（只做一次）

信令镜像由 GitHub Actions（`.github/workflows/signal-image.yml`）在 `main` 有相关改动时自动构建，推送到 `ghcr.io/xxhuid/rapport-signal`。GitHub 新建的镜像包**默认是私有的**，VPS 匿名拉不下来。第一次构建成功后（仓库 Actions 页里 "Signal image" 变绿），二选一：

- **推荐：设为公开**。GitHub 个人主页 → Packages → `rapport-signal` → Package settings → Danger Zone → Change visibility → Public。仓库本身是公开的，镜像里没有任何机密（密钥、域名、配置都在 VPS 的 `/srv/rapport`），公开没有额外风险。
- 保持私有：在 GitHub 建一个只有 `read:packages` 权限的 token（classic PAT），在 VPS 上登录一次：`echo <token> | sudo docker login ghcr.io -u xxhuid --password-stdin`。token 存在 VPS 的 `/root/.docker/config.json` 里，注意不要泄露。

如果还没有构建过（Actions 里没有 "Signal image" 的成功记录），在仓库 Actions 页选 "Signal image" → Run workflow 手动跑一次。

### 5.2 启动

```bash
cd /opt/rapport/src/deploy/signal
sudo docker compose pull           # 拉信令和 Caddy 镜像
sudo docker compose up -d
sudo docker compose ps             # signal 和 caddy 都应是 running
sudo docker compose logs -f        # Ctrl+C 退出查看，不影响运行
```

### 5.3 备选：在 VPS 上本机构建

GHCR 拉不下来、或想用未合并的代码时才用。需要约 2 GB 内存（不够先按第 2 节加 swap），第一次 10–30 分钟；1 核 1 GB 的机器不建议。在 `.env` 里加一行：

```
COMPOSE_FILE=docker-compose.yml:docker-compose.build.yml
```

然后：

```bash
cd /opt/rapport/src/deploy/signal
sudo docker compose build signal
sudo docker compose pull --ignore-buildable     # 只拉 Caddy
sudo docker compose up -d
```

改回拉取镜像：删掉 `.env` 里这一行，再按 5.2 执行。

日志里应看到：

- signal：`rapport-signal-server 0.2.0`、`serving listen=127.0.0.1:8080 registration=Invite`；
- caddy：`certificate obtained successfully`（第一次申请证书，通常 1 分钟内）。

## 6. 检查

在 VPS 上：

```bash
curl -fsS https://<域名>/healthz ; echo     # 应输出 ok
curl -sI https://<域名>/ | head -1          # 应是 404（其他路径一律 404）
```

在**欧洲电脑**和**大陆电脑**上（PowerShell）：

```powershell
Test-NetConnection <域名> -Port 443
```

```powershell
curl.exe -sS https://<域名>/healthz
```

`TcpTestSucceeded : True` 且输出 `ok`，说明这一刻 TCP 443 和证书都没问题；**稳不稳定要靠第 9 节的 24 小时测试**。

## 7. 创建邀请码

新设备注册需要邀请码（`registration = "invite"`）。两台电脑各一个（也可以 `--uses 2` 生成一个用两次）：

```bash
cd /opt/rapport/src/deploy/signal
sudo docker compose exec -e USER="$USER" signal /usr/local/bin/rapport-signal-server \
    /etc/rapport/signal.toml invite create --uses 1 --days 7 --note "EU PC, 2.13 test"
sudo docker compose exec -e USER="$USER" signal /usr/local/bin/rapport-signal-server \
    /etc/rapport/signal.toml invite create --uses 1 --days 7 --note "CN PC, 2.13 test"
```

邀请码明文**只显示这一次**，记下来；服务器只存它的哈希。其他命令（同样的前缀）：`invite list`、`invite cancel <哈希前缀>`、`audit`。`-e USER="$USER"` 让审计记录里写上你的 SSH 用户名。

## 8. 每日异地备份（可选，以后再配）

**2.13 测试阶段可以先跳过本节**，信令跑稳定后再配。不配备份时，至少在更新前按第 12 节手动复制一份数据目录。开始配之前先装 `sqlite3` 并建本机备份目录：`sudo apt install -y sqlite3 && sudo install -d -m 0700 /srv/rapport/backups`。

信令数据库（设备表、邀请记录）每天备份一次，本机保留 30 天，并复制到**另一台机器**（如普通线路 VPS）。数据库里没有密码或私钥，但有设备 ID、公钥、IP 等元数据，备份目标也要只允许你访问。

1. 在 VPS 上生成备份专用的 SSH 密钥，并把公钥加到备份目标机器：

   ```bash
   sudo ssh-keygen -t ed25519 -N '' -f /root/.ssh/rapport_backup -C rapport-backup
   sudo cat /root/.ssh/rapport_backup.pub
   ```

   在备份目标机器上：建目录（如 `/srv/rapport-backups`，只允许该用户访问），把上面的公钥加入该用户的 `~/.ssh/authorized_keys`。然后在 VPS 上试一次登录，接受主机指纹：

   ```bash
   sudo ssh -i /root/.ssh/rapport_backup <备份用户>@<备份机器> true
   ```

2. 写备份配置 `/srv/rapport/backup.env`：

   ```bash
   sudo tee /srv/rapport/backup.env >/dev/null <<'EOF'
   BACKUP_REMOTE=<备份用户>@<备份机器>:/srv/rapport-backups/
   BACKUP_SSH_KEY=/root/.ssh/rapport_backup
   BACKUP_KEEP_DAYS=30
   EOF
   sudo chmod 600 /srv/rapport/backup.env
   ```

3. 手动跑一次，应看到 `local copy ...` 和 `copied to ...`：

   ```bash
   sudo bash /opt/rapport/src/deploy/signal/backup.sh
   ```

4. 每天 03:17 自动执行（按服务器时区；VPS 一般是 UTC，即北京时间 11:17）：

   ```bash
   echo '17 3 * * * root /bin/bash /opt/rapport/src/deploy/signal/backup.sh >> /var/log/rapport-backup.log 2>&1' \
       | sudo tee /etc/cron.d/rapport-signal-backup
   ```

   退出码：0 成功；3 本机备份成功但没复制出去（看 `/var/log/rapport-backup.log`）；1 失败。

**恢复**（换机器或数据库损坏时）：

```bash
cd /opt/rapport/src/deploy/signal
sudo docker compose stop signal
sudo mv /srv/rapport/data/signal.db /srv/rapport/data/signal.db.broken
sudo rm -f /srv/rapport/data/signal.db-wal /srv/rapport/data/signal.db-shm
sudo sh -c 'gunzip -c /srv/rapport/backups/signal-<时间>.db.gz > /srv/rapport/data/signal.db'
sudo chown 65532:65532 /srv/rapport/data/signal.db && sudo chmod 600 /srv/rapport/data/signal.db
sudo docker compose start signal
```

备份之后才注册的设备会被要求重新注册（需要邀请码，或用 `allow-key` 放行）。

## 9. 两台电脑挂被控端，测 24 小时

### 9.1 准备 release 版被控端

在开发电脑上构建（不带 `dev-lan` 等开发功能）：

```powershell
cargo build --release -p rapport-agent
```

把 `target\release\rapport-agent.exe` 复制到两台电脑的同一类位置，如 `D:\Rapport\rapport-agent.exe`。release 版的数据目录是**程序所在目录下的 `data\machine\`**（如 `D:\Rapport\data\machine\`），配置文件是其中的 `agent.toml`，日志在其中的 `logs\`。已经装过的电脑直接覆盖程序即可（先在托盘里退出）。

### 9.2 改 `agent.toml`

第一次运行会自动生成模板，没有的话新建。**欧洲电脑**直连核心：

```toml
signal_urls = ["wss://<域名>/v1/ws"]
autostart = true
invite_code = "第 7 节生成的邀请码"
```

**大陆电脑**先连优化线路 VPS 上的入口（第 11 节要先做完），核心直连作为备用（按顺序尝试，失败自动换下一个）：

```toml
signal_urls = ["wss://<入口域名>/rapport/v1/ws", "wss://<域名>/v1/ws"]
autostart = true
invite_code = "第 7 节生成的另一个邀请码"
```

- 每台电脑用自己的邀请码。注册成功后 `invite_code` 这一行会被自动删掉。
- 以前连过开发用的临时信令的电脑，在新服务器上是"未知设备"，会自动用邀请码重新注册，得到新的设备 ID（正常）。
- 欧洲电脑上的控制端也借用本机被控端的信令连接，改完后控制端同样连新服务器。

然后启动 `rapport-agent.exe`（或注销再登录，让它自启动）。打开当天的日志 `data\machine\logs\agent-YYYY-MM-DD.log`（文件名和行内时间都是 **UTC**），应看到：

```
... INFO signaling: online at wss://<域名>/v1/ws as <设备 ID>
```

### 9.3 测试期间

- **至少 24 小时，必须包含北京时间晚高峰 20:00–23:00**（= UTC 12:00–15:00 = 欧洲冬令时 13:00–16:00）。
- **关掉睡眠**，否则睡眠会被算成断线（测完可以改回）：

  ```powershell
  powercfg /change standby-timeout-ac 0
  ```

- 尽量不重启、不断网。有计划内的中断（重启、换网络、拔网线）记下时间，统计时排除。
- 两台电脑可以互相对照：两边同时断，问题多半在核心一侧；只有大陆断，看是入口还是"入口 → 核心"这一段（第 11.C 节第 2 步的检查）。

## 10. 统计日志，做判断

### 10.1 运行统计脚本

把 `deploy\tools\agent-log-stats.ps1` 复制到电脑上（或直接用开发电脑上的仓库），在被控端**仍在运行**时执行（`-Until (Get-Date)` 让最后一段在线时间算到现在）：

```powershell
powershell -ExecutionPolicy Bypass -File .\agent-log-stats.ps1 -Path "D:\Rapport\data\machine\logs" -Until (Get-Date)
```

只看某个时间之后（例如换到新服务器之后）的数据，加 `-Since "2026-12-12 10:00"`（本地时间）。大陆电脑的日志也可以打包拿到欧洲电脑上统计（不加 `-Until`，统计到最后一行）。

输出各行的意思：

| 行 | 含义 |
|---|---|
| `Window (UTC)` | 统计的时间范围 |
| `Agent starts` | 被控端启动次数 |
| `State at end` | 最后状态：`ONLINE`（在线）/ `OFFLINE`（运行中但没连上）/ 没在运行 |
| `Attempts ... success rate` | 连接尝试次数、成功、失败、成功率 |
| `Online ... (xx%)` | 被控端运行期间在线时间的比例 |
| `Disconnects` | 在线后掉线的次数；括号里是发生在北京晚高峰的次数 |
| `Outages` | 每段"运行中但离线"：次数、合计、最长、中位数；表格逐段列出开始时间（UTC 和北京时间）、是否晚高峰、时长、原因 |
| `Failed attempts by error` | 失败原因统计（如 `connect timed out`、TLS 错误、连接被重置） |

`Kind` 列：`startup` = 被控端刚启动、还没连上的那一段；`disconnect` = 在线后掉线。

服务器侧也可以对照（VPS 上）：`sudo docker compose logs --since 24h signal | grep <设备 ID>`。

### 10.2 判断标准（建议，你确认后按此执行）

**两边分别判断**。欧洲电脑看直连核心，大陆电脑看经入口（统计输出的 `By address` 会分别列出每个地址）。某一侧**稳定**，同时满足：

1. 能连上，失败原因里没有持续性的错误（如一直 `connect timed out` 或 TLS 握手失败）；
2. 在线比例 ≥ 99%（排除你记录的计划内中断）；
3. 24 小时内掉线不超过 3 次，每次 2 分钟内自动恢复；
4. 晚高峰时段和其他时段没有明显差别。

→ 两侧都稳定：结论写进 ADR 0003，**继续 2.13 的其余部署**（coturn、主机加固等）。

**欧洲侧不稳定**：欧洲到普通线路 VPS 实测质量很好，这种情况多半是核心本身的问题（看核心日志和 `docker compose ps`），先排查再重测。

**大陆侧不稳定**：先看是"大陆 → 入口"还是"入口 → 核心"：在优化线路 VPS 上 `curl` 核心的 `/healthz`（第 11.C 节第 2 步）。入口 → 核心不稳，评估把核心挪到别处；大陆 → 入口不稳，按 ADR 0003 推翻条件加一个大陆能连上的入口（如备案域名的国内 CDN），**再测 24 小时**，通过后才继续。

介于两者之间时，把统计输出和两台电脑的 `logs\` 打包发给 Claude 一起看。

## 11. 大陆入口（nginx 或 Caddy，优化线路 VPS 上，必做）

入口是另一台机器上的**无状态反向代理**：自己终结 TLS（443、自己的域名证书），再用 `wss` 连到核心，并把客户端真实 IP 放进 `X-Forwarded-For`。它只看得到元数据，认证后的内容是端到端密封的（ADR 0003 第 5 条）。主机加固要求与核心相同。

在**优化线路 VPS**（Ubuntu）上做，入口域名记为 `<入口域名>`（A 记录指向这台机器，同样只做 DNS 解析、不开 CDN 代理）。服务商控制台和 ufw 放行 TCP 80、443。

入口用 **nginx（A）或 Caddy（B）二选一**，效果相同：都去掉 `/rapport` 前缀后转发 `/v1/ws` 和 `/healthz`，其余返回 404。Caddy 自动申请和续期证书，步骤更少；这台机器上已经有别的程序占用 443 时，用能和它共存的那个。

### 11.A nginx

1. 安装并申请证书：

   ```bash
   sudo apt update && sudo apt install -y nginx certbot
   sudo ufw allow 80/tcp && sudo ufw allow 443/tcp
   sudo mkdir -p /var/www/certbot
   sudo certbot certonly --webroot -w /var/www/certbot -d <入口域名> -m <你的邮箱> --agree-tos -n
   ```

   （第一次申请前 nginx 需要先能响应 80 端口：可以先只放第 2 步配置里的 `listen 80` 那段，申请成功后再放完整配置。）

2. 复制 `deploy/entry/nginx-entry.conf.example` 到 `/etc/nginx/conf.d/rapport-entry.conf`，把 `ENTRY_DOMAIN` 换成 `<入口域名>`、`CORE_DOMAIN` 换成 `<域名>`。路径前缀默认 `/rapport/`，转发时去掉（`proxy_pass` 结尾的 `/` 不能少）；不想要前缀就按文件里的注释改。

   ```bash
   sudo nginx -t && sudo systemctl reload nginx
   ```

### 11.B Caddy（Docker）

```bash
sudo ufw allow 80/tcp && sudo ufw allow 443/tcp
cd /opt/rapport/src/deploy/entry       # 还没有代码就先按 13.2 末尾 git clone
sudo cp .env.example .env
sudo nano .env      # 填 ENTRY_DOMAIN=<入口域名>、CORE_DOMAIN=<域名>、ACME_EMAIL=<你的邮箱>
sudo docker compose up -d
sudo docker compose logs --tail 30 caddy     # 应看到为 <入口域名> 取得证书，没有 error
```

`Caddyfile` 直接用仓库里的（`deploy/entry/Caddyfile`），不用改；以后 `git pull` 后 `sudo docker compose restart caddy` 即可生效。

### 11.C 两种方式共同的后续步骤

1. **在核心上信任这个入口**，否则所有经入口的人会被当成同一个 IP 一起限流。把入口机器的公网 IPv4（有 IPv6 的话也加上）写进两处：

   - `/srv/rapport/signal.toml`：`trusted_proxies = ["127.0.0.1", "<入口 IP>"]`
   - `/srv/rapport/Caddyfile`：取消 `trusted_proxies static ...` 那行的注释，换成 `<入口 IP>`

   ```bash
   cd /opt/rapport/src/deploy/signal
   sudo docker compose restart signal caddy
   ```

2. 检查。先在**优化线路 VPS 上**看"入口 → 核心"这一段（两台都在美国，预计很好）：

   ```bash
   curl -sS https://<域名>/healthz && ping -c 20 <VPS IP>
   ```

   应输出 `ok`，`ping` 丢包 0%。再在**大陆电脑上**经入口访问：

   ```powershell
   curl.exe -sS https://<入口域名>/rapport/healthz
   ```

   也应输出 `ok`。

3. 大陆电脑的 `agent.toml` 按第 9.2 节，**入口放前面**、核心直连作为备用。

## 12. 更新与回滚

信令镜像标签（`.env` 里的 `RAPPORT_SIGNAL_TAG`）：

| 标签 | 含义 |
|---|---|
| `main` | `main` 分支最新一次构建（默认） |
| `sha-<7 位提交号>` | 某一次构建，固定不变；回滚用 |
| `0.2.0` 这类版本号 | 打 `v0.2.0` 标签时构建 |

可用的标签在 GitHub 个人主页 → Packages → `rapport-signal` 里能看到；当前运行的是哪一个：`sudo docker compose images signal`。

**更新**：

```bash
cd /opt/rapport/src
sudo git pull                                             # 取新的 compose 文件和配置模板
cd deploy/signal
# 先备份数据库：配了第 8 节就运行 sudo bash backup.sh；没配就复制一份：
sudo docker compose stop signal
sudo cp -a /srv/rapport/data "/srv/rapport/data.bak-$(date +%Y%m%d-%H%M)"
sudo docker compose pull
sudo docker compose up -d
sudo docker compose logs --tail 50 signal
curl -fsS https://<域名>/healthz ; echo
```

模板（`signal.toml`、`Caddyfile`）有更新时，对比后手动合并到 `/srv/rapport/` 里的副本：

```bash
diff /opt/rapport/src/deploy/signal/signal.toml /srv/rapport/signal.toml
```

**回滚**：把 `.env` 里的 `RAPPORT_SIGNAL_TAG` 改成之前那次的 `sha-…`（更新前用 `sudo docker compose images signal` 记下当时的镜像，或在 Packages 页面里找），然后：

```bash
cd /opt/rapport/src/deploy/signal
sudo docker compose pull signal
sudo docker compose up -d
```

问题修好后改回 `main` 再 `pull` + `up -d`。如果新版本改过数据库结构，旧版本可能打不开新数据库：此时停掉 signal，用**更新前复制的那份数据目录**（或第 8 节的备份）替换 `/srv/rapport/data`，再启动。

本机构建（第 5.3 节）时：更新用 `sudo docker compose build signal && sudo docker compose pull --ignore-buildable && sudo docker compose up -d`；回滚用 `sudo git checkout <提交或标签>` 后重新构建。

已建立的远程会话不经过信令，更新或重启信令只影响这段时间内发起新连接；被控端会自动重连。

## 13. 中继（coturn，优化线路 VPS 上）

**为什么要它**：两台电脑在不同网络时，要靠 STUN 打洞才能直连；打洞不成功（对称 NAT、公司网络），或者 UDP 被掐断（大陆约 9% 的时段一开始 UDP 就不通，ADR 0003），就只能经中继转发。中继只转发加密后的数据，看不到画面和键盘内容（ADR 0003 第 5 条）。

**放在哪里**：优化线路 VPS（普通线路到大陆丢包太高，不能做中继；ADR 0003 第 7 条），和入口在同一台机器，与信令核心不在一台。客户端用三种方式连它，都会收集、由 ICE 自己选：UDP 3478、TCP 3478、TLS 5349（TCP 和 TLS 由客户端的本机 TURN 桥转换，`docs/stage2-ice-recovery-design.md` 3.2）。

以前按聊天里的说明起过一个只做 STUN 的容器（`rapport-stun`）的话，先停掉删掉，coturn 同时提供 STUN：

```bash
sudo docker rm -f rapport-stun 2>/dev/null || true
```

### 13.1 防火墙

服务商控制台的安全组和 ufw 都要放行：

```bash
sudo ufw allow 3478/udp
sudo ufw allow 3478/tcp
sudo ufw allow 5349/tcp
sudo ufw allow 49160:49359/udp      # 中继端口段，与配置里 min-port/max-port 一致
```

### 13.2 TURN 密钥（机密，与核心同一把）

coturn 用信令核心第 4 节生成的**同一个** `turn_secret` 校验凭证。从普通线路 VPS 复制过来（不经第三方、不贴进聊天）。

密钥目录是 `0500`、属主 65532，普通用户进不去，所以不能直接 `scp` 那个路径（新版 `scp` 这时会报 `No such file or directory`，其实是没有权限）。先在普通线路 VPS 上临时复制一份给自己的用户，传完立即删掉：

```bash
# 1. 在普通线路 VPS 上（用你平时登录的用户）
sudo ls -l /srv/rapport/secrets/          # 应看到 turn_secret
sudo install -m 0400 -o "$USER" /srv/rapport/secrets/turn_secret ~/turn_secret
```

```bash
# 2. 在优化线路 VPS 上
sudo mkdir -p /srv/rapport-turn/certs && sudo chmod 0700 /srv/rapport-turn
sudo scp <你的用户>@<普通线路 VPS IP>:turn_secret /tmp/turn_secret
sudo chmod 0400 /tmp/turn_secret
sudo wc -c /tmp/turn_secret               # 应为 64
```

```bash
# 3. 回到普通线路 VPS，删掉临时副本
shred -u ~/turn_secret
```

（两台机器之间不能 `scp` 时，也可以在普通线路 VPS 上 `sudo cat /srv/rapport/secrets/turn_secret`，在优化线路 VPS 上用 `sudo sh -c 'umask 077; cat > /tmp/turn_secret'` 粘贴后按 Ctrl+D，再用 `wc -c` 核对是 64。）

生成配置（把 `<VPS 公网 IP>` 和 `<入口域名>` 换成实际值；配置里含密钥，所以权限 `0400`）：

```bash
cd /opt/rapport/src && sudo git pull
sudo sh -c 'umask 077; sed -e "s/PUBLIC_IP/<VPS 公网 IP>/g" -e "s/TURN_DOMAIN/<入口域名>/g" \
    deploy/turn/turnserver.conf.example > /srv/rapport-turn/turnserver.conf;
    printf "static-auth-secret=%s\n" "$(cat /tmp/turn_secret)" >> /srv/rapport-turn/turnserver.conf'
sudo shred -u /tmp/turn_secret
sudo chown 65534:65534 /srv/rapport-turn/turnserver.conf && sudo chmod 0400 /srv/rapport-turn/turnserver.conf
```

（优化线路 VPS 上还没有代码的话，先 `sudo git clone https://github.com/xxhuid/rapport-desk.git /opt/rapport/src`。）

### 13.3 证书（TLS 5349 用）

coturn 直接用入口域名已有的证书，`sync-cert.sh` 把它复制成 coturn 能读的文件，每天检查一次、续期后自动重新加载：

- 入口是 nginx + certbot（第 11 节）：证书在 `/etc/letsencrypt/live/<入口域名>/fullchain.pem` 和 `privkey.pem`。
- 入口是 Docker 里的 Caddy：证书在 Caddy 数据卷里，先找到路径：

  ```bash
  sudo find / -path '*certificates*' -name '<入口域名>.crt' 2>/dev/null
  ```

  同一目录下的 `<入口域名>.crt` 和 `<入口域名>.key` 就是证书和私钥。

```bash
sudo /opt/rapport/src/deploy/turn/sync-cert.sh <证书路径> <私钥路径>
sudo ls -l /srv/rapport-turn/certs      # 应显示两个 -r-------- 65534 65534 文件
sudo crontab -e                          # 加一行（换成实际路径）：
# 17 4 * * * /opt/rapport/src/deploy/turn/sync-cert.sh <证书路径> <私钥路径>
```

### 13.4 启动并检查

```bash
cd /opt/rapport/src/deploy/turn
sudo docker compose up -d
sudo docker compose logs --tail 30 turn
```

日志里应能看到监听 3478 和 5349、没有 `cannot read` 或证书错误。

在**一台 Windows 电脑上**检查 TCP 和 TLS 端口能连上（UDP 无法这样测，第 13.5 节连接后看路径即可）：

```powershell
Test-NetConnection <入口域名> -Port 3478
Test-NetConnection <入口域名> -Port 5349
```

两项都应 `TcpTestSucceeded : True`。欧洲电脑也测一次：欧洲到优化线路 VPS 的 UDP 已知被掐，TCP / TLS 一直没测过（设计 3.5），结果请记下告诉我。

### 13.5 让信令下发中继地址

在**普通线路 VPS（核心）**上编辑 `/srv/rapport/signal.toml`，把 `[turn]` 段里注释掉的示例换成（`region` 只能是小写字母和数字，最长 16 个字符，界面会显示成地域名，如 `usw` 显示"美国西部"）：

```toml
[[turn.servers]]
region = "usw"
urls = [
    "stun:<入口域名>:3478",
    "turn:<入口域名>:3478?transport=udp",
    "turn:<入口域名>:3478?transport=tcp",
    "turns:<入口域名>:5349?transport=tcp",
]
```

```bash
cd /opt/rapport/src/deploy/signal && sudo docker compose restart signal
```

然后两台电脑重新连接一次：控制端视频窗口的工具栏会显示当前路径（"直连 · IPv4""中继 · 美国西部 · TLS"等），两边日志里每次路径变化有一行 `path ... -> ...`，每分钟一行 `path summary`。

### 13.6 已经部署过的：把 `user-quota` 改为 30

2026-12-23 起，断线恢复时客户端每次都会重新申请中继，旧的 `user-quota=10` 可能不够用（设计 12.2）。在优化线路 VPS 上执行（会让正在走中继的会话中断一次，挑没人用的时候做）：

```bash
sudo sed -i 's/^user-quota=.*/user-quota=30/' /srv/rapport-turn/turnserver.conf
sudo grep '^user-quota' /srv/rapport-turn/turnserver.conf      # 应为 user-quota=30
sudo ls -l /srv/rapport-turn/turnserver.conf                   # 仍应为 -r-------- 65534 65534
cd /opt/rapport/src/deploy/turn && sudo docker compose up -d --force-recreate turn
sudo docker compose logs --tail 30 turn
```

### 13.7 以后再做

- TURN 的 TLS 改用 443：443 已被入口占用，需要在前面加一个按 SNI 分流的四层代理（nginx `stream`），或者给 TURN 另一个 IP。先用 5349，被干扰再改（设计 3.5）。
- 主机加固（`security.md` 6.3）：SSH 只用密钥、禁止 root 密码登录、`fail2ban`、`unattended-upgrades`、chrony。
- 信令日志保留 30 天（目前 Docker 按大小轮转，约 200 MB）。

## 14. 常见问题

| 现象 | 原因与处理 |
|---|---|
| Caddy 日志里证书申请失败 | 域名没解析到这台 VPS、80/443 没放行（服务商安全组也要放）、DNS 开了代理。修好后 `sudo docker compose restart caddy` |
| `/healthz` 返回 502 | 信令没在运行：`sudo docker compose logs signal` 看原因 |
| 信令日志 `cannot read /run/secrets/turn_secret` 或 `opening /var/lib/rapport/signal.db` 失败 | 权限不对：`sudo chown -R 65532:65532 /srv/rapport/data /srv/rapport/secrets/turn_secret`，数据目录 `0700`、密钥 `0400` |
| 被控端日志 `refused the registration: an invite code is required` | `agent.toml` 没写 `invite_code`，或格式不对（要带引号） |
| 被控端日志 `the invite code is not valid, expired or used up` | 邀请码输错、过期或已用完：重新生成一个 |
| 被控端日志一直 `connect timed out` | 这台电脑到 VPS 的 TCP 443 不通：先用第 6 节的 `Test-NetConnection` 确认；欧洲电脑出现这种情况就是第 10.2 节的"不稳定" |
| 统计脚本提示无法运行脚本 | 用文中的 `powershell -ExecutionPolicy Bypass -File ...` 方式运行 |
