<div align="center">

# MsgDistill · 群聊消息脱水器

**你的注意力很贵，不配用来读周五晚上的 `[微笑]`、领导的无能狂怒，和 50 条“收到！辛苦了🌹”。**

*一套冷血的群聊情绪脱水与分级防火墙：把工作群、班级群里的红点、官腔、PUA、阴阳怪气、无能狂怒、道德绑架和刷屏废话全部外包给自动化与大模型。平时彻底眼不见为净，每晚只收一份干巴巴的执行清单——命中白名单或高风险词的原话自动静默留证。*

</div>

## 看看它帮你把什么垃圾场变成了什么

### 场景一：周五下班前 · 1 元红包钓鱼 + 笑里藏刀 PUA + 越界“自愿”

**原群血压现场：**

```text
19:45 行政小美：[微信红包] 祝大家周末愉快！（手气红包 1 元 100 个，全群炸锅）
19:46 行政小美：@所有人 抢到红包的宝子麻烦把公司公众号最新推文转发朋友圈哦，
      配文“为公司的匠心点赞✨”，保留 24 小时不屏蔽，今晚 21 点前把截图发群里接龙~
      没抢到的同学也要积极参与，体现团队凝聚力嘛[愉快]

20:18 王总：@所有人 这么晚打扰大家休息不好意思哈[微笑] 刚陪集团领导复盘完，老实说，
      看到咱们组这个季度的颗粒度和交付意识，我心里挺不是滋味的。现在大环境什么样
      大家心里都有数，外面排着队想进来的大把，我一直在上面替大家扛着压力，但有些
      同学连最基本的 owner 意识和闭环思维都没有，每天到点就走，消息半天不回，
      你让我年底绩效怎么替你说话？
      我也不是要求大家加班，周六下午 14:00 前把这份表填完发群里，自愿参加，但我会
      逐份看，谁对团队有敬畏心一目了然[微笑] 别等周一晨会投屏未交名单再说没看见。
      [文件] Q4复盘与个人价值自证表_v7_终版_别改格式.xlsx

20:19 张经理：收到王总！您说得太透彻了，确实是我们自己格局没打开，我今晚通宵先打个样！🙏🌹
20:19 李组长：收到！王总一直在背后替我们负重前行，大家真的要知感恩，我马上拉齐！💪🔥
（……中间省略 38 条“已转发[截图]”、“收到！领导辛苦了🌹”、“+1”与毒鸡汤公众号……）

20:31 HRBP-Lisa：@所有人 温馨提示：下周一全员签新版《自愿放弃年假及弹性工时知情书》，
      不签视为对公司制度有异议哦~[愉快]
20:34 王总助理：[图片]（不配一个字，随手甩了张模糊的考勤扣款新规截图）
```

**MsgDistill 脱水后（每晚 22:00 日报示意，实际邮件为分级 HTML 排版）：**

- **1 元红包钓鱼转发 + 八百字 PUA + 38 条“收到🌹”与朋友圈截图刷屏** → 静默进粉碎机，一滴精神内耗不沾身。
- **邮箱日报 & 滴答清单自动建任务：**
  ```text
  【三级 · 高风险/越界/强制】
  [周六 14:00 前] 填写《Q4复盘与个人价值自证表》并发群里 | [文件] Q4复盘与个人价值自证表_v7_终版_别改格式.xlsx
  [下周一] HR 要求签署《自愿放弃年假及弹性工时知情书》| 含越界/强制条款

  【二级 · 常规动作（可自行忽略）】
  [今晚 21:00 前] 行政要求转发公司公众号推文至朋友圈并截屏接龙（无强制约束，建议评估后决定）

  【硬底线兜底 · 非纯文本防漏】
  [无明确截止] 王总助理发送了非纯文本内容 | [图片]（请核对原群）
  ```
- **静默留证**：将王总 / HR 列入白名单或配置高风险关键词后，上述“自愿加班 + 绩效威胁”“自愿放弃年假”的完整原文、发送人与时间戳会自动追加落盘至 `data/evidence/YYYY-MM.jsonl`——平时不脏眼，真要扯皮或仲裁时一秒翻账。

### 场景二：工作日午后 · 无能狂怒 + 大群当众甩锅（留证防翻账）

**原群血压现场：**

```text
15:12 某总监：@所有人 有些人脑子是不是只用来显高的？？？自己看看交上来的是什么东西，
      改了三天做成一坨答辩，客户刚才指着我鼻子骂，我真替你们脸红！真以为离了谁
      地球不转了是吧？别跟我找客观理由，我只看结果！不会干就趁早腾位置，别在这混日子！！！

15:15 某总监：@你 之前我就说过这个口径风险太大，让你按 B 方案走，谁让你自作主张改的？
      这次客户投诉你自己写检讨复盘，别拉着全组给你背锅！

15:24 某总监：呵，发了十二分钟连个喘气的都没有，个个都是大爷，请不动了是吧[微笑]
      合着就我一个人替项目着急呗？今天18点前把改好的方案发群里，改不好今晚谁也别想走。
```

**MsgDistill 脱水后（触发当天硬时效即时告警示意）：**

```text
【紧急三级 · 硬时效 + 单独@我】
[今天18点前] 提交修改后的项目方案至大群；某总监单独 @你 要求针对口径变更提交复盘
（原话含人身攻击、甩锅指责与强压情绪，已静默落盘留证）
```

所有脏话、阴阳怪气、反问句和情绪宣泄被瞬间剥离成一行冷淡指令——心率纹丝不动，手头活照常干；单独 `@你` 以及命中白名单/高风险词的原话会静默追加保存在本地留证文件里（哪怕事后翻脸不认账或撤回历史定责口径，早已同步落盘的记录也能一秒翻出原始上下文）。

### 场景三：周末假民主 · “自愿” AA 298 团建 + 60 秒语音方阵

**原群血压现场：**

```text
18:20 部门经理：@所有人 大家最近都辛苦了！为了增进团队感情，这周日组织去郊区农家乐团建，
      早上 7:30 公司楼下集合，晚上 21:00 回来。公司贴 50，个人 AA 298/人，家属欢迎自带
      （费用同上）。完全自愿哈，不强制！不过大老板也会来，不去的话麻烦在下面接龙写明
      具体原因，周六中午 12 点前我统一报给老板审批[微笑]
18:22 部门经理：[语音 59"]
18:23 部门经理：[语音 60"]
18:24 部门经理：[语音 58"]（夹杂风声、车喇叭声和 40 秒“嗯……那个……怎么说呢……”）
18:25 同事A：感谢老板破费！已接龙！这种提升团队凝聚力的好机会必须参加！🎉🎉
（……中间省略 26 条接龙刷屏与“太期待了！！”……）
```

**MsgDistill 脱水后（每晚 22:00 日报示意）：**

```text
【二级 · 常规动作清单】
[周六 12:00 前] 确认是否参加周日郊区团建（07:30-21:00，个人 AA 298 元，不去需填原因）

【硬底线兜底 · 非纯文本防漏】
[无明确截止] 部门经理连续发送了 3 条 [语音]（请按需在原群转文字核对）
```

道德绑架、假民主话术和 26 条拍马屁接龙全部蒸发；连环语音方阵命中非纯文本硬兜底，既不会在白天打断你的专注，也不会漏掉万一藏在最后 3 秒里的正事。

### 场景四：高校班级/社团群 · 二手官僚立规矩 + 形式主义三件套

**原群血压现场：**

```text
20:30 某部长：@所有人 强调一下群规！刚才看到有学弟学妹在通知下面只回“收到”，非常不礼貌！
      以后所有部门通知，统一按“收到+姓名+学号+学长/学姐辛苦了”格式回复，三分钟内未回的
      扣平时考核分！不要把社会上的散漫习气带进学生组织，基本的上下级意识要有！！

20:40 辅导员：@所有人 各位同学务必高度重视！！学院紧急通知，明天上午 10:00 前全员完成
      《安全承诺书》《心理普测》《青年大学习》三件套，截全屏带右上角时间打包发学委！
      每次都是咱们班拖全院后腿，不要让我一个个去催，评奖评优一票否决到时候别来哭！！
20:41 同学A：收到+张三+2024xxxx+学长辛苦了！老师辛苦了🌹
（……中间省略 58 条复制粘贴格式回复、砍一刀链接、卖二手自行车、误发信息后撤回……）
21:05 学委：[聊天记录] 学院最新补充要求
```

**MsgDistill 脱水后（每晚 22:00 日报 & 滴答清单示意）：**

```text
【二级 · 常规动作清单】
[明天 10:00 前] 完成安全承诺书 / 心理普测 / 青年大学习，截全屏（带右上角时间）打包发学委

【硬底线兜底 · 非纯文本防漏】
[无明确截止] 学委转发了 [聊天记录] 学院最新补充要求（请核对原群）
```

二手官僚的官威、导员的感叹号轰炸和 58 条复读机刷屏一键清空，只留你真正要动手干的事。

## 装完之后，你的每一天长这样

1. **白天（彻底护心流）**：把低质量群在手机里永久**免打扰 + 折叠**，一整天不用点开。只有命中`关键人 / 单独@我 + 紧急词（如“今天/今晚/点前/立刻”等）`的三级急事，系统才会结合近 30 分钟上下文二次核验，确认含当天或数小时内硬截止时才破例发一封标红紧急邮件叫醒你。

2. **按窗口出日报（5 折错峰）**：可通过 `/admin` 配置每日单次（如 `21:00`）或多段自然断点窗口（默认 `11:50, 17:50, 22:00`），趁 DeepSeek 错峰低价时段批量脱水，邮箱躺着一封剥离了所有 `[微笑]`、感叹号、阴阳怪气与施压语气的冷淡日报（若窗口内无新消息会自动跳过）；二、三级待办通过邮件直通**滴答清单收集箱**。

3. **随时热改（浏览器 10 秒搞定）**：打开 `http://127.0.0.1:<LOCAL_PORT>/admin` 并使用 `ADMIN_TOKEN` 登录（`HttpOnly + SameSite=Strict` Cookie 会话），可热改监控群（`@chatroom` ID）、关键人白名单（支持微信 `wxid` 精确匹配 + 称呼关键词兜底）、高风险/紧急关键词、汇总窗口（`digest_times`）以及**离线告警免打扰时段（`watchdog_quiet_hours`）**，点「保存并生效」立即生效，无需重启服务。

## 三个灵魂拷问，先交底再上车

### 1. 万一 AI 抽风，把老板/导员的通知当垃圾删了怎么办？

**底线不交给大模型自觉，全靠代码层硬卡死。**

* 白名单关键人（`vip_senders`，支持 `sender_id` 精确匹配与显示名关键词兜底）、所有非纯文本消息（`[图片]` / `[文件]` / `[聊天记录]` / `[小程序]`）以及**单独 `@我`**，入库时直接打死 `never_drop=1`。就算模型把它们丢进了垃圾桶，代码也会强行捞回放进“硬底线兜底区”。

* 同时精准区分**单独 `@我`**与高频滥用的**`@所有人`**——后者不会触发硬兜底，群发废话和半夜鸡汤照删不误。

### 2. 安全底线：为什么不封号、也不社死？

* **物理级只读**：整个代码库里**连发消息的接口都没写**，绝不自动回复，绝不因为模型幻觉在群里留下把柄。

* **无 DLL 注入、不碰高风险协议端**：Windows 采集端只把本地数据库快照复制到临时目录解密读取，读完立刻销毁，绝不写入原库目录；且通过加密 SSH 隧道（`-L <LOCAL_PORT>:127.0.0.1:<PORT>`）转发流量，云端服务只绑定 `127.0.0.1`，公网零端口暴露。

* **如实说边界**：采集端依赖 Windows 桌面端微信登录并将消息落盘同步，**只开机不登录电脑微信时不会采集到新消息**（建议在 PC 微信开启开机自启与自动登录；手机端保留原生“免打扰群仍提醒 `@我`”兜底白昼急事）。每次电脑开机并登录微信后，采集端会自动从游标断点补齐离线期间同步下来的消息；后台通过 Windows 计划任务 + `wscript.exe` 调用 `deploy/run_hidden.vbs` 静默运行，零黑框闪窗；云端 Watchdog 默认 `20 分钟`判离线、**每次掉线仅发 1 封离线 + 1 封恢复**，并在 `23:00-08:30` 免打扰。

### 3. 为什么能塞进吃灰小鸡，还几乎零成本？

* **常驻内存 `< 50 MiB`**：`firewall.py` 故意把 `OpenAI` + `httpx` 客户端关在短生命周期子进程里按需拉起、用完即放，主进程不常驻重型 SDK，1G / 2G 吃灰 VPS 随便塞。

* **钱包无感**：默认走 DeepSeek（国内直连免代理，也支持 `.env` 一键切 Gemini 或任意 OpenAI 兼容接口），内置 `OFF_PEAK_ONLY=true` 门禁避开工作日高峰（`09:00-12:00`、`14:00-18:00`），每晚一次或错峰批量脱水，成本极低。

## 目录一览

| 文件 | 作用 |
| ----- | ----- |
| `firewall.py` | 云端单文件防火墙（FastAPI + SQLite + APScheduler + SMTP + `/admin` 热配置页 + Watchdog） |
| `collector.py` | Windows 本地只读增量采集端（临时目录 WAL 合并 + 解密 + 重叠窗口去重 + 断点游标） |
| `start_collector.ps1` | Windows 采集监督进程（单实例互斥锁 + 自动重连 SSH 隧道 + 60 秒增量轮询 + 心跳文件） |
| `deploy/watchdog_collector.ps1` | Windows 巡检看门狗（每 5 分钟检查进程树/心跳/健康接口，异常自动清理重启，支持退避期豁免） |
| `deploy/run_hidden.vbs` | Windows 无窗启动包装器（通过 `wscript.exe` 隐藏拉起 `.ps1`，消除定时任务闪窗） |
| `deploy/wx_firewall.service` | Linux systemd 生产服务单元（默认绑定 `127.0.0.1:${WX_FW_PORT}`） |
| `.env.example` | 服务端与本机采集端统一环境变量模板 |
| `requirements.txt` | 云端服务端 Python 依赖 |
| `collector-requirements.txt` | Windows 采集端轻量 Python 依赖 |
| `tests/test_firewall.py` | 服务端单元测试（鉴权、入库去重、定时窗口、兜底、Watchdog、`/admin` 表单） |
| `tests/test_collector.py` | 采集端单元测试（URL 解析、群匹配、游标恢复、重叠窗口防重、回填与 WAL 校验） |
| `tests/test_watchdog_contract.py` | Windows 脚本契约与集成测试（UTF-8 BOM / ASCII / CRLF、PS 5.1 AST、`run_hidden.vbs`、退避豁免） |
| `LICENSE` | MIT 开源协议 |

## 完整部署指引（人类 & AI 代理通用）

### 总体架构与环境要求

```text
[Windows 本机: PC 微信客户端]
   └─(只读拷贝解密 snapshot)─▶ collector.py ──▶ http://127.0.0.1:<LOCAL_PORT>
                                                       │
         计划任务 \MsgDistill                            │ SSH 本地端口转发 (-L)
         (wscript.exe -> run_hidden.vbs)               ▼
[Linux VPS: /opt/wx_firewall] ◀──────────────── ssh -N <SSH_ALIAS>
   └─ systemd wx_firewall (uvicorn 仅监听 127.0.0.1:<PORT>)
        ├─ /ingest, /api/groups, /api/heartbeat (INGEST_TOKEN)
        ├─ /admin, /api/config, /digest/run     (ADMIN_TOKEN + Cookie)
        └─ APScheduler 定时脱水 ──▶ SMTP 邮件日报 / 急件告警 / 滴答清单
```

* **云端 VPS**：Linux（含 `systemd` + `Python >= 3.10` + `curl`）。
* **本机电脑**：Windows 10/11（含 Windows 桌面版微信 + OpenSSH 客户端 + `Python >= 3.10` + PowerShell 5.1）。

> **给 AI 助手的执行前检查清单（请先向用户确认以下信息后再动手）**：
> 1. **SSH 登录方式**：VPS 地址/别名、SSH 端口、用户名与私钥路径（建议免密登录）。
> 2. **自定义监听端口 `<PORT>`**：自选 1 个服务端与本机均未被占用的高位端口（示例均用 `<PORT>` 占位；Windows 上需避开 `netsh interface ipv4 show excludedportrange protocol=tcp` 列出的保留范围）。
> 3. **大模型与邮箱凭据**：`LLM_API_KEY`（如 DeepSeek Key）、`SMTP_HOST` / `SMTP_PORT` / `SMTP_USER` / `SMTP_PASS`（如 QQ 邮箱授权码）、`USER_EMAIL` 与可选 `DIDA_EMAIL`。
> 4. **本地微信只读密钥**：用户需自行提前导出 `all_keys.json`（含 `_db_dir` 及 `contact/contact.db`、`message/message_*.db` 的 `enc_key`），**切勿用脚本强行注入或修改微信进程**。

---

### 第一步：部署云端防火墙（Linux VPS）

`deploy/wx_firewall.service` 默认工作目录为 `/opt/wx_firewall`（如改目录请同步修改该 `.service` 文件）。以下以 root（或具 sudo 权限用户）在 VPS 上执行：

1. **放置代码与安装依赖**：

```bash
mkdir -p /opt/wx_firewall && cd /opt/wx_firewall
# 从仓库克隆或上传代码到 /opt/wx_firewall 后：
python3 -m venv venv
./venv/bin/pip install --no-cache-dir -r requirements.txt
```

2. **生成随机 Token 并配置 `.env`**：

```bash
cp .env.example .env
# 生成 3 组独立 32 字节随机 hex 密钥，分别填入 INGEST_TOKEN / ADMIN_TOKEN / ADMIN_SESSION_SECRET：
python3 -c "import secrets; [print(secrets.token_hex(32)) for _ in range(3)]"
chmod 600 .env
```

编辑 `/opt/wx_firewall/.env`，至少填写下列必填项（**注意：务必显式加上 `WX_FW_PORT`，systemd 启动参数会读取它**）：

| 变量 | 说明 | 示例 / 建议值 |
| --- | --- | --- |
| `WX_FW_PORT` | 服务端回环监听端口（**`wx_firewall.service` 必填**） | `<PORT>` |
| `LLM_PROVIDER` / `LLM_API_KEY` / `LLM_BASE_URL` / `LLM_MODEL` | 大模型配置（默认 DeepSeek 国内直连） | `deepseek` / `<KEY>` / `https://api.deepseek.com` / `deepseek-chat` |
| `SMTP_HOST` / `SMTP_PORT` / `SMTP_USER` / `SMTP_PASS` | 邮件服务器（如 QQ 邮箱 SSL `465` + 授权码） | `smtp.qq.com` / `465` |
| `USER_EMAIL` / `DIDA_EMAIL` | 日报与告警接收邮箱 / 滴答清单收集箱（至少填 1 个） | `you@example.com` |
| `INGEST_TOKEN` / `ADMIN_TOKEN` / `ADMIN_SESSION_SECRET` | 三组高强度随机密钥（严格隔离采集与管理权限） | 上一步生成的随机 hex |
| `DIGEST_TIMES` | 汇总窗口（逗号分隔 `HH:MM`，支持单个如 `21:00` 或三段式） | `21:00` 或 `11:50,17:50,22:00` |
| `HEARTBEAT_TIMEOUT_SEC` / `WATCHDOG_REPEAT_SEC` / `WATCHDOG_QUIET_HOURS` | Watchdog 掉线阈值（秒）、重复间隔（`0`=每次掉线只发 1 封）、免打扰时段 | `1200` / `0` / `23:00-08:30` |

3. **安装 systemd 服务并核验回环监听**：

```bash
cp /opt/wx_firewall/deploy/wx_firewall.service /etc/systemd/system/wx_firewall.service
systemctl daemon-reload
systemctl enable --now wx_firewall
sleep 2

# 验收 1：服务状态为 active，且仅监听 127.0.0.1:<PORT>（不能监听 0.0.0.0）
systemctl is-active wx_firewall
ss -tlnp | grep <PORT>

# 验收 2：存活与就绪探针返回 200
curl -fsS http://127.0.0.1:<PORT>/health/live
echo ""
curl -fsS http://127.0.0.1:<PORT>/health/ready
echo ""
```

4. **服务端端到端冒烟验收**（使用实际 `.env` 中的 Token 和端口）：

```bash
set -a && source /opt/wx_firewall/.env && set +a

# 1. 写入 1 条水群消息 + 1 条带文件通知
curl -fsS -X POST "http://127.0.0.1:${WX_FW_PORT}/ingest" \
  -H "Content-Type: application/json" \
  -H "x-token: ${INGEST_TOKEN}" \
  -d '[
    {"group_name":"示例工作群","sender":"普通同事","msg_type":"text","content":"收到！辛苦了","ts":1700000001,"at_me":false},
    {"group_name":"示例工作群","sender":"某老师","msg_type":"file","content":"[文件] 提交表.xlsx 周六14:00前提交至邮箱","ts":1700000002,"at_me":false}
  ]'

# 2. 立即触发一次测试汇总（?force=true 跳过高峰避让检查）
curl -fsS -X POST "http://127.0.0.1:${WX_FW_PORT}/digest/run?force=true" \
  -H "x-admin-token: ${ADMIN_TOKEN}"
```

邮箱收到测试日报即说明服务端链路、LLM 调用与 SMTP 投递全部通畅。

---

### 第二步：配置 Windows 免密 SSH 隧道

在 Windows 本机 `%USERPROFILE%\.ssh\config` 添加连接别名（将 `<SSH_ALIAS>`、`<VPS_IP>`、`<SSH_USER>` 与私钥文件名替换为实际值，确保可非交互登录）：

```sshconfig
Host <SSH_ALIAS>
    HostName <VPS_IP>
    User <SSH_USER>
    Port 22
    IdentityFile C:\Users\<你的用户名>\.ssh\<私钥文件名>
    IdentitiesOnly yes
    ServerAliveInterval 30
    ServerAliveCountMax 3
```

PowerShell 验证免密连通性（必须零密码提示直接返回 `ssh_ok`）：

```powershell
ssh -F "$env:USERPROFILE\.ssh\config" -o BatchMode=yes -o ConnectTimeout=10 <SSH_ALIAS> "echo ssh_ok"
```

---

### 第三步：安装并验证 Windows 只读采集端

在 Windows 仓库目录 `<REPO_DIR>` 下执行：

1. **安装轻量依赖并放入密钥文件**：

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install --upgrade pip
.\.venv\Scripts\pip install -r collector-requirements.txt
```

将第三方本地只读工具导出的 `all_keys.json` 放到 `<REPO_DIR>\all_keys.json`（或写到 `.env` 的 `WX_KEYS_FILE` 路径）。其必需字段结构如下：

```json
{
  "_db_dir": "C:\\Users\\<你的用户名>\\Documents\\xwechat_files\\<你的wxid>\\db_storage",
  "contact/contact.db": { "enc_key": "<64位十六进制密钥>" },
  "message/message_0.db": { "enc_key": "<64位十六进制密钥>" }
}
```

> 若本地存在多个 `message_N.db` 分片（如 `message_1.db`），需一并包含在 `all_keys.json` 中，否则未包含的分片会被跳过。

2. **填写本机 `.env`（必须在运行 `--dry-run` 之前配置）**：

复制模板 `copy .env.example .env`，取消注释并填写本机采集段参数（`collector.py` 启动时会校验服务地址配置）：

```ini
INGEST_TOKEN=<与服务端一致的INGEST_TOKEN>
WX_FW_URL=http://127.0.0.1:<LOCAL_PORT>
WX_FW_PORT=<服务端监听的PORT>
WX_SSH_LOCAL_PORT=<LOCAL_PORT，通常与WX_FW_PORT相同>
WX_SSH_HOST=<第二步中的SSH_ALIAS>
# 可选：若 all_keys.json 不在仓库根目录，指定绝对路径
# WX_KEYS_FILE=D:\path\to\all_keys.json
```

3. **本地只读解码验收（不推送云端）**：

```powershell
# 确保电脑桌面版微信已登录，并至少拉取过消息到本地数据库
.\.venv\Scripts\python.exe .\collector.py --dry-run --no-wait --stats-only --groups "<填一个真实存在的群名或@chatroom>"
```

输出出现 `Scan complete: matched_groups=1 collected=<N>` 且无解密报错，说明本地 DB 路径与 `all_keys.json` 完全正确。

---

### 第四步：配置 Windows 无窗静默后台守护（零闪窗）

> **重要提示（尤其是 AI 代理执行部署时）**：
> * 直接在终端里运行 `start_collector.ps1` 会在工具子进程回收或关掉终端时连带终止采集进程；
> * 定时任务若直接执行 `powershell.exe -WindowStyle Hidden` 每 5 分钟会瞬间弹出黑框再隐藏；
> * 必须通过 **`wscript.exe //B //Nologo "<REPO_DIR>\deploy\run_hidden.vbs"`** 配合 Windows 计划任务运行：既零闪窗，又脱离终端生命周期持久存活。

在 PowerShell 中注册 `\MsgDistill` 计划任务（每 5 分钟巡检 + 开机登录自启）并立即触发：

```powershell
$RepoDir = (Get-Location).Path
$VbsPath = Join-Path $RepoDir "deploy\run_hidden.vbs"

$action = New-ScheduledTaskAction -Execute "wscript.exe" -Argument "//B //Nologo `"$VbsPath`""
$triggerRepeat = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
$triggerLogon  = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 5) `
    -MultipleInstances IgnoreNew

Register-ScheduledTask -TaskName "MsgDistill" `
    -Action $action `
    -Trigger @($triggerRepeat, $triggerLogon) `
    -Settings $settings `
    -Force | Out-Null

Start-ScheduledTask -TaskName "MsgDistill"
Start-Sleep -Seconds 8
```

**全链路验收检查**（另开命令或等几秒后核验以下 4 项）：

```powershell
# 1. 检查监督状态文件：repo_dir 中文路径正常、supervisor_pid / ssh_pid > 0、phase 不停留在错误态
Get-Content .\logs\collector_supervisor.json -Raw -Encoding UTF8

# 2. 检查采集日志：看到 SSH tunnel verified healthy 与 Entering 60s incremental polling loop...
Get-Content .\logs\collector_ps.log -Tail 10 -Encoding UTF8

# 3. 核验看门狗静默巡检返回 0
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\deploy\watchdog_collector.ps1
echo "WATCHDOG_EXIT=$LASTEXITCODE"

# 4. 核验本机转发与管理页均返回 200
Invoke-WebRequest -Uri "http://127.0.0.1:<LOCAL_PORT>/health/live" -UseBasicParsing | Select-Object StatusCode, Content
Invoke-WebRequest -Uri "http://127.0.0.1:<LOCAL_PORT>/admin" -UseBasicParsing | Select-Object StatusCode
```

---

### 第五步：进入 `/admin` 控制台完成热配置与日常调优

1. 浏览器打开 **`http://127.0.0.1:<LOCAL_PORT>/admin`**（注意根路径 `/` 返回 `404`，控制台入口是 `/admin`），输入 `.env` 里的 `ADMIN_TOKEN` 登录。
2. **推荐把监控群与白名单换成稳定 ID（防改名失配）**：
   可在仓库目录用以下只读脚本从本机 `contact.db` 列出所有群的 `@chatroom` ID 和成员微信 ID（仅读取本地临时副本，不修改任何库）：

   ```powershell
   @'
   import sqlite3, tempfile
   from pathlib import Path
   from contextlib import closing
   import collector

   db_dir = collector.auto_find_db_dir(collector.DEFAULT_KEYS_FILE)
   key_map = collector.load_key_map(collector.DEFAULT_KEYS_FILE)
   with tempfile.TemporaryDirectory() as tmp:
       out = Path(tmp) / "contact.db"
       collector.decrypt_db_with_wal(db_dir / "contact" / "contact.db", key_map["contact/contact.db"], out)
       with closing(sqlite3.connect(out)) as conn:
           for u, rem, nick, alias in conn.execute("SELECT username, remark, nick_name, alias FROM contact WHERE username LIKE '%@chatroom'"):
               disp = (rem or "").strip() or (nick or alias or u).strip()
               print(f"{disp}\t{u}")
   '@ | .\.venv\Scripts\python -
   ```

   - `watched_groups`：填入 `@chatroom` ID（兼容精确群名，建议换用 `@chatroom` ID）。
   - `vip_senders`：支持混合配置——把老师/辅导员的精确微信 ID（如 `wxid_...`）和兜底称呼词（如 `辅导员, 班长, 老师, 教务`）一起填进去，按英文/中文逗号或换行分隔。
3. **汇总时间与免打扰时段**：
   - `digest_times`：支持只填 1 个时间（如 `21:00`）或逗号分隔多个时间（如 `11:50, 17:50, 22:00`，中英文逗号均可）。
   - `watchdog_quiet_hours`：默认 `23:00-08:30`，留空保存即可关闭夜间免打扰。
4. **日常使用建议**：在桌面版微信 **设置 → 通用设置** 勾选「开机时自动启动微信」，并在手机端授权自动登录，这样每次开机即可全自动接管采集与补采。

## 常见问题排查

| 现象 | 排查方式与原因 | 解决方式 |
| --- | --- | --- |
| 浏览器打不开 `http://127.0.0.1:<LOCAL_PORT>/admin` | 先看 `netstat -ano \| Select-String ":<LOCAL_PORT>"`；若无监听，检查计划任务与 `logs\watchdog.log`、`logs\collector_ps.log` | 确认访问的是 `/admin` 而非 `/`；检查 `%USERPROFILE%\.ssh\config` 免密登录是否正常；运行 `Start-ScheduledTask -TaskName "MsgDistill"` |
| `collector.py` 报 `未配置 WX_FW_URL、WX_SSH_LOCAL_PORT 或 WX_FW_PORT` | 本机 `.env` 未填写服务端地址或端口 | 在仓库 `.env` 中配置 `WX_FW_URL`、`WX_FW_PORT`、`WX_SSH_LOCAL_PORT` |
| `start_collector.ps1` 日志频繁出现 `SSH exited early` | SSH 别名/私钥权限/`BatchMode=yes` 失败或服务端端口未起来 | 本机手动测 `ssh -F "$env:USERPROFILE\.ssh\config" -o BatchMode=yes <SSH_ALIAS> "echo ok"`；服务端核查 `systemctl status wx_firewall` 与 `ss -tlnp \| grep <PORT>` |
| 微信收到消息但日报没扫到 | `collector_ps.log` 是否正在轮询？`matched_groups` 是否为 `0`？PC 微信是否未登录？ | 登录 PC 微信待消息同步落盘；确认群 `@chatroom` ID 在 `/admin` 的 `watched_groups` 中 |
| 编辑 `.env` 改完参数不生效 | 服务端 `.env` 为启动时加载 | 修改服务端 `/opt/wx_firewall/.env` 后执行 `systemctl restart wx_firewall`；`/admin` 页面的表单项热保存即时生效，无需重启 |

## 本地单元测试

完整运行服务端、采集端与 Windows Watchdog 契约测试：

```powershell
.\.venv\Scripts\python -m pip install -r requirements.txt -r collector-requirements.txt
.\.venv\Scripts\python -m unittest discover -s tests -v
```

> 如需在干净仓库上确认没有误提交隐私信息（密钥、真实端口、真实微信 ID 等），可在提交前检查 `git status` 确保 `.env`、`all_keys.json`、`collector_state.json`、`logs/`、`data/` 均未进入版本跟踪。

## 免责声明与开源协议

本项目仅用于个人设备上的自有聊天记录备份、降噪筛选与日程管理，请勿用于任何违反平台协议或侵犯他人隐私的用途。

基于 MIT License 开源（详见仓库根目录 `LICENSE`）。如果它也帮你省下了每天的血压和注意力，欢迎点个 ⭐。
