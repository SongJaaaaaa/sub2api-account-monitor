# Sub2API 账号监控器

一个独立部署在服务器上的 Sub2API 账号监控面板。它从本机 Sub2API `admin/accounts` 同步账号，定时读取远程用量，按规则启用或关闭账号调度，并记录监控流水和操作日志。

## 功能

- 同步 Sub2API 后台账号列表。
- 每个账号单独配置监控开关、触发模式、远程阈值、本地额度、轮询间隔和冷却时间。
- 支持三种触发模式：远程增量阈值、二次确认增加、只监控。
- 触发后自动设置账号 `status=active` 和 `schedulable=true`。
- 本地额度用完后自动禁用账号并进入冷却。
- 监控记录支持删除、清空、总额度展示。
- 账号监控、监控记录、操作日志支持页面定时刷新。
- 面板版本号支持检测 GitHub 更新并一键更新 `app.py`。

## 文件

- `app.py`：主程序，包含 HTTP 面板、SQLite 数据库、Sub2API API 客户端、后台轮询线程。
- `install.py`：安装脚本，用于复制文件、生成凭据、写入 systemd 服务。
- `account-monitor.service`：systemd 服务模板。
- `version.json`：更新清单，面板点击版本号时会读取它。
- `AGENTS.md`：给 AI/维护者看的代码结构和修改约束。
- `CHANGELOG.md`：变更记录。

## 快速部署

```bash
sudo mkdir -p /opt/account-monitor
sudo cp app.py install.py account-monitor.service /opt/account-monitor/
sudo python3 /opt/account-monitor/install.py --domain monitor.example.com --sub2api-url http://127.0.0.1:8080
sudo systemctl restart account-monitor
```

如果只想手动运行：

```bash
ACCOUNT_MONITOR_BASE=/opt/account-monitor python3 app.py --serve
```

默认监听：

```text
127.0.0.1:18089
```

建议用 Caddy 或 Nginx 做 HTTPS 反向代理。

## 更新机制

面板右上角会显示当前版本号。点击版本号后，程序会读取设置页里的“更新清单地址”。清单格式如下：

```json
{
  "version": "1.1.0",
  "app_url": "https://raw.githubusercontent.com/SongJaaaaaa/sub2api-account-monitor/main/app.py",
  "notes": "更新说明"
}
```

当 `version` 高于当前 `APP_VERSION` 时，确认后会下载 `app_url`，备份当前 `app.py`，替换文件并重启 `account-monitor` 服务。

## 开发

本项目是单文件 Python 应用，依赖 Python 标准库和前端 CDN。开发前建议：

```bash
python3 -m py_compile app.py
```

不要把服务器上的 `data/`、`logs/`、`credentials.json`、`panel-credentials.txt` 提交到仓库。

## GitHub 发布

```bash
git init
git add .
git commit -m "Initial release"
gh repo create sub2api-account-monitor --public --source . --remote origin --push
```

如果仓库名或用户名不是 `SongJaaaaaa/sub2api-account-monitor`，请同步修改：

- `APP_VERSION` 附近的 `DEFAULT_UPDATE_MANIFEST_URL`
- `version.json` 里的 `app_url`
- 面板设置页里的“更新清单地址”
