# AI 维护说明

本仓库是 Sub2API 账号监控器。修改代码时保持外科式改动，优先读现有实现，不要做无关重构。

## 架构

- `app.py` 是主入口。
- SQLite 数据库路径由 `ACCOUNT_MONITOR_BASE` 决定，默认 `/opt/account-monitor/data/account-monitor.db`。
- HTTP 面板由 `BaseHTTPRequestHandler` 提供，主要 API 在 `Handler.do_GET()` 和 `Handler.handle_api()`。
- 前端在 `render_spa()` 返回的 HTML 字符串中，当前生效的是后定义的 Element Plus 版本。
- 后台轮询由 `monitor_loop()` 调用 `due_configs()` 和 `monitor_one()`。
- Sub2API 访问集中在 `Sub2APIClient`。

## 修改约束

- 小心中文乱码，文件统一按 UTF-8 处理。
- 不要提交运行时敏感文件：`data/`、`logs/`、`credentials.json`、`panel-credentials.txt`。
- 不要直接修改 Sub2API 数据库，优先使用 Sub2API API。
- 修改监控状态机时要检查这些函数：`monitor_one()`、`activate_account()`、`disable_for_budget()`、`due_configs()`。
- 修改前端时注意 `render_spa()` 有历史版本残留，当前生效的是文件后半段的 Element Plus 版本。
- 轻量验证使用 `python3 -m py_compile app.py`。

## 更新机制

- 当前版本在 `APP_VERSION`。
- 默认更新清单在 `DEFAULT_UPDATE_MANIFEST_URL`。
- 清单格式见 `version.json`。
- 自更新入口：`/api/update/check` 和 `/api/update/apply`。
- 自更新会备份当前 `app.py`，替换后调用 `systemctl restart account-monitor`。

## 发布流程

1. 修改 `APP_VERSION`。
2. 修改 `version.json` 的 `version` 和 `notes`。
3. 运行 `python3 -m py_compile app.py`。
4. 提交并推送到 GitHub。
5. 服务器面板点击右上角版本号检测更新。
