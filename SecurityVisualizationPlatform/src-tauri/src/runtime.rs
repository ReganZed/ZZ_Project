use crate::{db, model::*, sources, windows_app, Shared};
use anyhow::Result;
use std::{sync::atomic::Ordering, thread, time::Duration};
use tauri::{AppHandle, Emitter};
pub fn publish(app: &AppHandle) {
    let _ = app.emit("changed", ());
}

pub fn run(app: AppHandle, s: Shared) {
    let mut previous = now();
    loop {
        let ts = now();
        let missed = ts - previous > 60;
        if missed {
            if let Ok(db) = s.db.lock() {
                let _ = db.execute("UPDATE sources SET next=0 WHERE next<? AND retry=0", [ts]);
            }
        }
        if let Err(e) = clock(&app, &s, ts, missed) {
            eprintln!("调度异常 {e}");
        }
        previous = ts;
        let lock = s.wake.0.lock().unwrap();
        let wait = if s.running.load(Ordering::Relaxed) {
            5
        } else {
            (morning(day(ts) + i64::from(ts >= morning(day(ts)))) - ts).clamp(1, 20)
        };
        let (mut refresh, _) = s
            .wake
            .1
            .wait_timeout_while(lock, Duration::from_secs(wait as u64), |v| !*v)
            .unwrap();
        *refresh = false;
    }
}
fn clock(app: &AppHandle, s: &Shared, ts: i64, missed: bool) -> Result<()> {
    let busy = s.running.load(Ordering::Acquire);
    let mut sent = vec![];
    let mut updated = false;
    let due;
    {
        let mut db = s.db.lock().unwrap();
        if !busy {
            db::cleanup(&db, ts)?;
        }
        let d = day(ts);
        let today = morning(d);
        if (today - 300..today).contains(&ts) && db::pref(&db, "prefetch")? != d.to_string() {
            db.execute(
                "UPDATE sources SET next=0 WHERE next<=? AND retry=0 AND id!='nvd'",
                [today],
            )?;
            db::put(&db, "prefetch", &d.to_string())?;
        }
        due = !busy
            && db.query_row(
                "SELECT EXISTS(SELECT 1 FROM sources WHERE enabled AND next<=?)",
                [ts],
                |r| r.get::<_, bool>(0),
            )?;
        if due && missed {
            s.defer.store(ts + 60, Ordering::Relaxed)
        }
        let deferred = s.defer.load(Ordering::Relaxed);
        if !(deferred > ts && (due || busy) && ((ts - today).abs() > 5 || missed)) {
            let count = db.total_changes();
            db::daily(&mut db, ts, false)?;
            updated = db.total_changes() != count;
        }
        for notice in db::rows(
            &db,
            "SELECT id,title,body FROM notices WHERE state='待发送' LIMIT 8",
            [],
        )? {
            db.execute(
                "UPDATE notices SET state='发送中' WHERE id=?",
                [notice["id"].as_str().unwrap()],
            )?;
            sent.push(notice)
        }
    }
    if updated {
        publish(app)
    }
    if due && !s.running.swap(true, Ordering::AcqRel) {
        let s = s.clone();
        let app = app.clone();
        publish(&app);
        thread::spawn(move || {
            if let Err(e) = round(&app, &s, ts) {
                eprintln!("采集未完成 {e}");
            }
            s.running.store(false, Ordering::Release);
            s.signal();
            publish(&app)
        });
    }
    for notice in sent {
        let status = match windows_app::notify(
            app,
            notice["title"].as_str().unwrap(),
            notice["body"].as_str().unwrap(),
        ) {
            Ok(()) => "已提交系统",
            Err(_) => "系统通知不可用",
        };
        s.db.lock().unwrap().execute(
            "UPDATE notices SET state=? WHERE id=?",
            [status, notice["id"].as_str().unwrap()],
        )?;
        publish(app)
    }
    Ok(())
}
fn round(app: &AppHandle, s: &Shared, ts: i64) -> Result<()> {
    let mut ids = db::rows(
        &s.db.lock().unwrap(),
        "SELECT id FROM sources WHERE enabled AND next<=? ORDER BY next,rowid",
        [ts],
    )?
    .into_iter()
    .map(|v| v["id"].as_str().unwrap().to_string())
    .collect::<Vec<_>>();
    ids.sort_by_key(|id| match id.as_str() {
        "nvd" => 2,
        "kev" => 1,
        _ => 0,
    });
    let client = sources::client()?;
    for group in ids.chunks(3) {
        thread::scope(|scope| {
            for id in group {
                let c = &client;
                scope.spawn(move || {
                    let result = (|| -> Result<()> {
                        let Some(src) = source(id) else { return Ok(()) };
                        let cur = db::cursor(&s.db.lock().unwrap(), id)?;
                        s.pending.lock().unwrap().push(id.clone());
                        let batch = sources::collect(c, src, cur);
                        db::sync(&mut s.db.lock().unwrap(), src, batch, now())?;
                        Ok(())
                    })();
                    s.pending.lock().unwrap().retain(|x| x != id);
                    if let Err(e) = result {
                        eprintln!("来源写入失败 {e}");
                    }
                    s.signal();
                    publish(app)
                });
            }
        });
    }
    {
        let mut db = s.db.lock().unwrap();
        db::daily(&mut db, now(), true)?;
    }
    if !s.analyzing.load(Ordering::Relaxed) && db::settings(&s.db.lock().unwrap())?.auto_ai {
        let (state, a) = (s.clone(), app.clone());
        thread::spawn(move || crate::ai::automatic(&state, &a));
    }
    Ok(())
}
