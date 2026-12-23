#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod ai;
mod db;
mod model;
mod runtime;
mod sources;
mod windows_app;
use anyhow::{ensure, Result};
use model::*;
use rusqlite::Connection;
use serde_json::{json, Value};
use std::{
    sync::{
        atomic::{AtomicBool, AtomicI64, Ordering},
        Arc, Condvar, Mutex,
    },
    thread,
};
use tauri::{Manager, State};

pub struct Core {
    db: Mutex<Connection>,
    running: AtomicBool,
    pending: Mutex<Vec<String>>,
    wake: (Mutex<bool>, Condvar),
    defer: AtomicI64,
    analyzing: AtomicBool,
}
pub type Shared = Arc<Core>;
impl Core {
    pub fn signal(&self) {
        *self.wake.0.lock().unwrap() = true;
        self.wake.1.notify_all()
    }
}
fn ipc<T>(r: Result<T>) -> Result<T, String> {
    r.map_err(|e| e.to_string())
}
#[tauri::command]
fn snapshot(state: State<Shared>, filter: db::Query) -> Result<Value, String> {
    ipc((|| {
        let db = state.db.lock().unwrap();
        let mut snapshot = db::view(&db, &filter, now())?;
        snapshot["running"] = json!(state.running.load(Ordering::Relaxed));
        snapshot["pending"] = json!(*state.pending.lock().unwrap());
        snapshot["analyzing"] = json!(state.analyzing.load(Ordering::Relaxed));
        snapshot["hasKey"] = json!(windows_app::credential(&windows_app::key_name(
            &db::settings(&db)?.endpoint
        ))
        .is_some());
        Ok(snapshot)
    })())
}
#[tauri::command]
fn detail(state: State<Shared>, id: i64) -> Result<Value, String> {
    ipc(db::detail(&state.db.lock().unwrap(), id))
}
#[tauri::command]
fn favorite(state: State<Shared>, id: i64) -> Result<(), String> {
    ipc(state
        .db
        .lock()
        .unwrap()
        .execute("UPDATE events SET star=NOT star WHERE id=?", [id])
        .map(|_| ())
        .map_err(Into::into))
}
#[tauri::command]
fn open_source(state: State<Shared>, url: String) -> Result<(), String> {
    ipc((|| {
        let allowed=SOURCES.iter().any(|s|s.url==url)||state.db.lock().unwrap().query_row("SELECT EXISTS(SELECT 1 FROM articles WHERE url=?1 UNION ALL SELECT 1 FROM codes WHERE 'https://nvd.nist.gov/vuln/detail/'||cve=?1)",[&url],|r|r.get::<_,bool>(0))?;
        ensure!(allowed, "只能打开已收录的公开链接");
        windows_app::open_link(&url)
    })())
}
pub fn request_refresh(state: &Shared, id: &str) -> Result<()> {
    let db = state.db.lock().unwrap();
    let n=db.execute("UPDATE sources SET next=0 WHERE enabled AND (?1='' OR id=?1) AND (retry=0 OR next<=?2) AND (?1!='' OR id!='nvd' OR ok=0 OR next<=?2) AND attempt<?3",rusqlite::params![id,now(),now()-60])?;
    if n == 0 && !state.running.load(Ordering::Acquire) {
        anyhow::bail!("最近已检查，来源正在冷却或已停用")
    }
    state.signal();
    Ok(())
}
#[tauri::command]
fn refresh(state: State<Shared>, id: String) -> Result<(), String> {
    ipc(request_refresh(&state, &id))
}
#[tauri::command]
fn toggle_source(state: State<Shared>, id: String, enabled: bool) -> Result<(), String> {
    ipc(state
        .db
        .lock()
        .unwrap()
        .execute(
            "UPDATE sources SET enabled=?,next=CASE WHEN retry=0 THEN 0 ELSE next END WHERE id=?",
            rusqlite::params![enabled, id],
        )
        .map(|_| ())
        .map_err(Into::into))?;
    state.signal();
    Ok(())
}
#[tauri::command]
fn test_notice(app: tauri::AppHandle) -> Result<(), String> {
    ipc(windows_app::notify(
        &app,
        "手机安全情报 · 通知测试",
        "测试通知，点击可返回情报平台。",
    ))
}
#[tauri::command]
fn update_config(
    state: State<Shared>,
    mut cfg: Settings,
    key: String,
    remove: bool,
) -> Result<(), String> {
    ipc((|| {
        ensure!(
            [15, 30, 60].contains(&cfg.interval)
                && (1..=100).contains(&cfg.cap)
                && (0..=cfg.cap).contains(&cfg.deep_cap),
            "检查频率或请求上限无效"
        );
        ensure!(
            cfg.budget == 0. || (cfg.in_price > 0. && cfg.out_price > 0.),
            "启用金额上限前请填写单价"
        );
        ensure!(
            [cfg.in_price, cfg.out_price, cfg.budget, cfg.monthly]
                .iter()
                .all(|x| x.is_finite() && *x >= 0.),
            "单价及预算须为非负数"
        );
        cfg.endpoint = cfg.endpoint.trim().trim_end_matches('/').to_owned();
        let u = url::Url::parse(&cfg.endpoint).map_err(|_| anyhow::anyhow!("请检查 Base URL"))?;
        ensure!(
            public_url(&cfg.endpoint).is_some()
                && u.query().is_none()
                && u.fragment().is_none()
                && !u.path().ends_with("chat/completions"),
            "请使用公开 HTTPS Base URL，不包含密钥、查询参数或接口后缀"
        );
        ensure!(
            cfg.model.len() <= 128 && cfg.deep_model.len() <= 128,
            "模型名过长"
        );
        let mut db = state.db.lock().unwrap();
        let old = db::settings(&db)?;
        cfg.model = cfg.model.trim().into();
        cfg.deep_model = cfg.deep_model.trim().into();
        if cfg.auto_ai && !remove && cfg.endpoint == old.endpoint {
            ensure!(
                !cfg.share.is_empty() && !cfg.model.is_empty(),
                "请指定模型及允许分析的来源"
            );
            ensure!(
                !key.trim().is_empty()
                    || windows_app::credential(&windows_app::key_name(&cfg.endpoint)).is_some(),
                "请先保存 API Key"
            );
        }
        let name = windows_app::key_name(&cfg.endpoint);
        if old.endpoint != cfg.endpoint || remove {
            windows_app::forget(&windows_app::key_name(&old.endpoint))?;
            cfg.auto_ai = false
        }
        if !remove && !key.trim().is_empty() {
            windows_app::save_credential(&name, key.trim())?;
        }
        if cfg.auto_ai {
            ensure!(
                windows_app::credential(&name).is_some()
                    && !cfg.model.trim().is_empty()
                    && !cfg.share.is_empty(),
                "请先填写模型和密钥，并勾选可发送的公开来源"
            )
        }
        if old.autostart != cfg.autostart {
            windows_app::startup(cfg.autostart)?;
        }
        let tx = db.transaction()?;
        if cfg.auto_ai && !old.auto_ai {
            db::put(&tx, "ai_since", &now().to_string())?;
        }
        if old.interval != cfg.interval {
            tx.execute(
                "UPDATE sources SET next=ok+? WHERE id IN ('thn','free','bc','zero') AND retry=0",
                [cfg.interval * 60],
            )?;
        }
        db::put(&tx, "settings", &serde_json::to_string(&cfg)?)?;
        if remove || old.endpoint != cfg.endpoint || !key.trim().is_empty() {
            db::put(&tx, "ai_status", "")?
        }
        tx.commit()?;
        Ok(())
    })())
}
#[tauri::command]
async fn analyze(state: State<'_, Shared>, id: i64) -> Result<(), String> {
    let s = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || ipc(ai::analyze(&s, id, true)))
        .await
        .map_err(|_| "模型任务异常".to_string())?
}
#[tauri::command]
fn quit_app(app: tauri::AppHandle) {
    app.exit(0)
}
#[tauri::command]
fn clear_data(state: State<Shared>, kind: String) -> Result<(), String> {
    let sql = match kind.as_str() {
        "clearRead" => "UPDATE events SET seen=0",
        "clearAI" => "UPDATE events SET ai=NULL,ai_version=0",
        _ => return Err("无效操作".into()),
    };
    ipc(state
        .db
        .lock()
        .unwrap()
        .execute(sql, [])
        .map(|_| ())
        .map_err(Into::into))
}
fn main() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            windows_app::show(app)
        }))
        .setup(|app| {
            let dir = app.path().app_local_data_dir()?;
            std::fs::create_dir_all(&dir)?;
            let db = db::open(&dir.join("brief.sqlite3"))?;
            let s = Arc::new(Core {
                db: Mutex::new(db),
                wake: (Mutex::new(false), Condvar::new()),
                defer: AtomicI64::new(now() + 60),
                pending: Mutex::new(vec![]),
                running: AtomicBool::new(false),
                analyzing: AtomicBool::new(false),
            });
            app.manage(s.clone());
            windows_app::tray(app.handle())?;
            if !std::env::args().any(|s| s == "--tray") {
                windows_app::show(app.handle())
            }
            let a = app.handle().clone();
            thread::spawn(move || runtime::run(a, s));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            snapshot,
            detail,
            favorite,
            open_source,
            refresh,
            toggle_source,
            update_config,
            test_notice,
            clear_data,
            analyze,
            quit_app
        ])
        .build(tauri::generate_context!())
        .expect("桌面程序初始化失败");
    app.run(|_, e| {
        if let tauri::RunEvent::ExitRequested {
            api, code: None, ..
        } = e
        {
            api.prevent_exit()
        }
    });
}
