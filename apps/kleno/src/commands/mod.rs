// SPDX-License-Identifier: GPL-3.0-or-later
use AppErrorCode::*;
use kleno_domain::*;
#[cfg(feature = "full-write")]
use kleno_executor::{self as ex, SessionPermit, store::Profile};
use kleno_providers::{clean, disk, monitor, startup, uninstall};
use kleno_win_read::{fs::WindowsFs, known_folders, registry, restart_manager};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
#[cfg(feature = "full-write")]
use std::path::PathBuf;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
    time::{SystemTime, UNIX_EPOCH},
};
#[cfg(feature = "full-write")]
mod actions;
mod catalog;
#[cfg(feature = "full-write")]
mod execution;
mod history;
#[cfg(feature = "full-write")]
mod inventory;
#[cfg(feature = "full-write")]
mod patch;
#[cfg(feature = "full-write")]
mod plans;
mod session;
mod settings;
#[cfg(test)]
mod tests;
use session::*;

type Res<T> = Result<T, AppErrorCode>;
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}
fn error(code: AppErrorCode) -> AppErrorDto {
    let hint = match code {
        ReadOnly => "当前模式仅供查看",
        Stale => "内容已变化，请刷新后重试",
        Protected => "未通过安全复验，请检查保护范围",
        Busy => "有操作正在进行，请稍后重试",
        Cancelled => "已取消操作",
        AckRequired => "确认已失效，请重新核对",
        NeedsReview => "记录无法核验，请检查配置和历史",
        Quota => "隔离仓容量不足",
        _ => "请求无效或目标已变化，请重新核对",
    };
    AppErrorDto {
        code,
        action_hint: hint.into(),
        retryable: matches!(code, Stale | Busy | Cancelled),
        invalidated_sources: vec![],
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<T> {
    request: T,
}
fn parse<T: DeserializeOwned>(v: Value) -> Res<T> {
    // Every request string is an opaque reference, enum, token or cursor.
    fn bounded(v: &Value) -> bool {
        match v {
            Value::Array(a) => a.len() <= 512 && a.iter().all(bounded),
            Value::Object(m) => m.values().all(bounded),
            Value::String(t) => !t.is_empty() && t.len() <= 128 && !t.chars().any(char::is_control),
            _ => true,
        }
    }
    if !bounded(&v) {
        return Err(InvalidRequest);
    }

    serde_json::from_value::<Envelope<T>>(v)
        .map(|e| e.request)
        .map_err(|_| InvalidRequest)
}
fn output(v: impl Serialize) -> Res<Value> {
    let v = serde_json::to_value(v).map_err(|_| InvalidRequest)?;
    fn safe(v: &Value) -> bool {
        match v {
            Value::Array(a) => a.iter().all(safe),
            Value::Object(m) => m.values().all(safe),
            Value::Number(n) => n.as_f64().is_some_and(|x| x.abs() <= 9007199254740991.),
            _ => true,
        }
    }
    safe(&v).then_some(v).ok_or(InvalidRequest)
}
fn local(label: &str, window: &str, origin: &str) -> bool {
    label == "main"
        && window == "main"
        && origin
            == if cfg!(feature = "custom-protocol") {
                "http://tauri.localhost"
            } else {
                "http://127.0.0.1:1420"
            }
}

#[derive(Clone)]
pub struct Host(Arc<Mutex<Session>>);
impl Host {
    pub fn new(restricted: bool) -> Self {
        Self(Arc::new(Mutex::new(Session::load(restricted))))
    }
    fn lock(&self) -> Res<MutexGuard<'_, Session>> {
        self.0.lock().map_err(|_| NeedsReview)
    }
    pub fn reload(&self) {
        if let Ok(mut s) = self.lock() {
            s.generations.clear();
            s.locks.clear();
            #[cfg(feature = "full-write")]
            {
                s.write.draft = None;
                s.write.picked.clear();
                s.write.records.clear();
            }
        }
    }
    pub fn window(&self, w: &tauri::Window, e: &tauri::WindowEvent) {
        if let tauri::WindowEvent::CloseRequested { api, .. } = e {
            let Ok(s) = self.0.try_lock() else {
                api.prevent_close();
                return;
            };
            if s.running {
                api.prevent_close()
            } else if s.config.settings.general.close_behavior == CloseBehavior::Minimize {
                api.prevent_close();
                drop(s);
                let _ = w.minimize();
            }
        }
    }
    pub fn handler(&self) -> impl Fn(tauri::ipc::Invoke) -> bool + Send + Sync + 'static {
        let host = self.clone();
        move |invoke| {
            let tauri::ipc::Invoke {
                message, resolver, ..
            } = invoke;
            let host = host.clone();
            resolver.respond_async(async move {
                tauri::async_runtime::spawn_blocking(move || {
                    let w = message.webview();
                    let url = w.url().map_err(|_| Protected)?;
                    if !local(
                        w.label(),
                        w.window().label(),
                        &url.origin().ascii_serialization(),
                    ) {
                        return Err(Protected);
                    }
                    let tauri::ipc::InvokeBody::Json(body) = message.payload() else {
                        return Err(InvalidRequest);
                    };
                    if !body.is_object() || body.to_string().len() > 131072 {
                        return Err(InvalidRequest);
                    }
                    host.dispatch(message.command(), body.clone())
                })
                .await
                .unwrap_or(Err(NeedsReview))
                .map_err(|e| tauri::ipc::InvokeError::from(error(e)))
            });
            true
        }
    }
    fn dispatch(&self, cmd: &str, v: Value) -> Res<Value> {
        if v != json!({})
            && !matches!(cmd, "query_file_locks" | "list_audit")
            && v.get("request").is_none()
        {
            return Err(InvalidRequest);
        }
        match cmd {
            "query_file_locks" => catalog::locks(self, v),
            "list_audit" => history::audit(self, parse(v)?),
            _ if v != json!({}) => self.native(cmd, v),
            "get_app_info" => output(self.lock()?.config.info()),
            "get_settings" => output(settings::view(&self.lock()?.config, false)),
            "get_license" => output(history::license()),
            "get_notices" => output(history::notices()),
            "get_monitor_snapshot" => output(monitor::snapshot(&kleno_win_read::pdh::PdhSource)),
            "scan_clean" => catalog::scan(self, "clean"),
            "scan_uninstall" => catalog::scan(self, "uninstall"),
            "scan_startup" => catalog::scan(self, "startup"),
            "scan_disk" => catalog::scan(self, "disk"),
            "list_quarantine" => history::vault(self),
            "list_backups" => history::backups(self),
            _ => self.native(cmd, v),
        }
    }
    #[cfg(feature = "readonly-host")]
    fn native(&self, _: &str, _: Value) -> Res<Value> {
        Err(ReadOnly)
    }
    #[cfg(feature = "full-write")]
    fn native(&self, cmd: &str, v: Value) -> Res<Value> {
        match self.lock()?.config.policy.mode {
            WriteMode::ReadOnlyPreference if cmd == "request_exit_read_only_next_launch" => {}
            WriteMode::FullWriteUser if cmd != "request_exit_read_only_next_launch" => {}
            _ => return Err(ReadOnly),
        }
        use OperationFamily::*;
        match cmd {
            "save_settings" => settings::save(self, parse(v)?),
            "reset_settings" => settings::reset(self, parse(v)?),
            "request_exit_read_only_next_launch" => settings::exit(self, parse(v)?),
            "pick_vault_root" if v == json!({}) => settings::pick(self, "vault"),
            "pick_backup_root" if v == json!({}) => settings::pick(self, "backup"),
            "pick_protected_path" if v == json!({}) => settings::pick(self, "path"),
            "build_plan" => plans::build(self, parse(v)?),
            "plan_restore" => plans::history(self, parse(v)?, Restore),
            "plan_purge" => plans::history(self, parse(v)?, Purge),
            "plan_rollback" => plans::history(self, parse(v)?, Rollback),
            "ack_high_risk" => plans::ack(self, parse(v)?),
            "execute_plan" => execution::execute(self, parse(v)?),
            "get_execution" => execution::status(self, parse(v)?, false),
            "cancel_plan" => execution::status(self, parse(v)?, true),
            "reveal_in_explorer" => execution::reveal(self, parse(v)?),
            _ => Err(InvalidRequest),
        }
    }
}
