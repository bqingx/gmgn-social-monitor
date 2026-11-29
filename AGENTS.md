# gmgn-social-monitor（开源仓库）

1. **边界**：订阅 GMGN 个人多平台社交监控流（含可选公共/翻译频道）并支持管理个人关注列表与备注（增删改查与备份恢复），只监听 `127.0.0.1`，不发帖、不交易。
2. **契约**：源码位于 `src/gmgn_social_monitor/`，入口为 `gmgn-bus` / `python -u -m gmgn_social_monitor.bus`（关注列表独立 CLI 为 `gmgn-following`，凭据签发为 `gmgn-credentials`，均按 `pyproject.toml` 声明），接口与事件字段见 README。凭据只来自 `GMGN_CREDENTIALS_FILE` 指向的 `0600` JSON 文件，续期时原子写回并持有 `<文件>.lock`；与其他监听器共用同一文件时靠这把锁互斥，不调用任何外部凭据程序。获取凭据由 `gmgn-credentials`（`gmgn_social_monitor.credentials`）走服务端自持 ECDSA P-256 私钥的 Hufu OAuth + DPoP 流程（接收 Telegram `@gmgnaibot` 一次性 `/tglogin` 链接，或经 `--import-json` 导入 JSON）；持锁时保存暂存为 `<文件>.incoming`，只由持锁进程接管。
3. **验证**：离线单测 `.venv/bin/python -m pytest -q`（默认排除 `live`）；改动上游协议、排查接口异常或发版前，先跑只读线上契约探针 `.venv/bin/python -m pytest -m live -v` 核对 Hufu DPoP、登录入口及各平台 Schema 是否漂移，再改代码。
