use crate::{
    model::*,
    sources::{Batch, Cursor},
};
use anyhow::{ensure, Result};
use rusqlite::{params, types::ValueRef, Connection, OptionalExtension, Params};
use serde_json::{json, Value};
use std::path::Path;

pub fn open(path: &Path) -> Result<Connection> {
    let db = Connection::open(path)?;
    let version: i32 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    ensure!(version <= 1, "数据库版本高于本程序，无法降级");
    db.execute_batch(include_str!("schema.sql"))?;
    for src in SOURCES {
        db.execute("INSERT OR IGNORE INTO sources(id) VALUES(?)", [src.id])?;
    }
    db.execute(
        "UPDATE notices SET state='提交状态不明' WHERE state='发送中'",
        [],
    )?;
    db.execute("UPDATE usage SET status='中断' WHERE status='请求中'", [])?;
    db.execute(
        "INSERT OR IGNORE INTO prefs VALUES('installed',?)",
        [now().to_string()],
    )?;
    revise(&db)?;
    Ok(db)
}
fn revise(db: &Connection) -> Result<()> {
    if pref(db, "relevance")? == "2" {
        return Ok(());
    }
    let tx = db.unchecked_transaction()?;
    let prior = rows(
        &tx,
        "SELECT id,src,item FROM events WHERE src NOT IN ('android','apple','huawei')",
        [],
    )?;
    for rec in prior {
        let id = rec["id"].as_i64().unwrap();
        let src = rec["src"].as_str().unwrap();
        let before: Item = serde_json::from_value(rec["item"].clone())?;
        let updated = if src == "kev" {
            if before.title.contains("iOS") && before.summary.contains("Cisco IOS") {
                None
            } else {
                Some(before)
            }
        } else {
            classify(before, src)
        };
        if let Some(item) = updated {
            let raw = serde_json::to_string(&item)?;
            tx.execute(
                "UPDATE events SET topic=?,severity=?,item=? WHERE id=?",
                params![item.topic, item.severity, raw, id],
            )?;
            tx.execute(
                "UPDATE versions SET snapshot=? WHERE event=? AND v=1",
                params![raw, id],
            )?;
        } else {
            tx.execute("UPDATE events SET topic=-1 WHERE id=?", [id])?;
        }
    }
    tx.execute("UPDATE sources SET count=(SELECT COUNT(*) FROM articles a JOIN events e ON a.event=e.id WHERE e.topic>=0 AND a.src=sources.id) WHERE id!='nvd'",[])?;
    put(&tx, "relevance", "2")?;
    tx.commit()?;
    Ok(())
}
pub fn pref(db: &Connection, k: &str) -> Result<String> {
    Ok(db
        .query_row("SELECT val FROM prefs WHERE key=?", [k], |r| r.get(0))
        .optional()?
        .unwrap_or_default())
}
pub fn put(db: &Connection, k: &str, v: &str) -> Result<()> {
    db.execute(
        "INSERT INTO prefs(key,val) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET val=excluded.val",
        [k, v],
    )?;
    Ok(())
}
pub fn settings(db: &Connection) -> Result<Settings> {
    let raw = pref(db, "settings")?;
    if raw.is_empty() {
        Ok(Settings::default())
    } else {
        Ok(serde_json::from_str(&raw)?)
    }
}
pub fn rows(db: &Connection, sql: &str, args: impl Params) -> Result<Vec<Value>> {
    let mut st = db.prepare_cached(sql)?;
    let names: Vec<String> = st.column_names().iter().map(|s| s.to_string()).collect();
    let mut res = vec![];
    let mut q = st.query(args)?;
    while let Some(r) = q.next()? {
        let mut obj = serde_json::Map::new();
        for (i, n) in names.iter().enumerate() {
            let val = match r.get_ref(i)? {
                ValueRef::Null | ValueRef::Blob(_) => Value::Null,
                ValueRef::Integer(n) => json!(n),
                ValueRef::Real(n) => json!(n),
                ValueRef::Text(t)
                    if matches!(n.as_str(), "item" | "ai" | "report" | "snapshot") =>
                {
                    serde_json::from_slice(t)?
                }
                ValueRef::Text(t) => json!(std::str::from_utf8(t)?),
            };
            obj.insert(n.clone(), val);
        }
        res.push(Value::Object(obj));
    }
    Ok(res)
}
pub fn cursor(db: &Connection, id: &str) -> Result<Cursor> {
    let mut c = db.query_row(
        "SELECT etag,modified,ok,ids FROM sources WHERE id=?",
        [id],
        |r| {
            Ok(Cursor {
                etag: r.get(0)?,
                modified: r.get(1)?,
                last: r.get(2)?,
                seen: serde_json::from_str(&r.get::<_, String>(3)?).unwrap_or_default(),
                pending: vec![],
            })
        },
    )?;
    if id == "nvd" {
        c.pending=db.prepare("SELECT c.cve FROM codes c JOIN events e ON e.id=c.event LEFT JOIN nvd n USING(cve)
 WHERE e.topic>=0 AND (n.checked IS NULL OR n.checked<?) GROUP BY c.cve ORDER BY n.checked IS NULL DESC,max(e.severity) DESC,max(e.published) DESC LIMIT 20")?
 .query_map([now()-30*86400],|r|r.get(0))?.collect::<rusqlite::Result<_>>()?;
    }
    Ok(c)
}
pub fn add_notice(db: &Connection, id: &str, title: &str, body: &str, enabled: bool) -> Result<()> {
    db.execute(
        "INSERT OR IGNORE INTO notices VALUES(?,?,?,?,?)",
        params![
            id,
            now(),
            title,
            body,
            if enabled { "待发送" } else { "仅应用内" }
        ],
    )?;
    Ok(())
}
fn cluster(item: &Item, src: &str) -> String {
    if matches!(
        src,
        "android" | "apple" | "huawei" | "zero" | "kev" | "arxiv" | "google"
    ) {
        return hash(&item.url);
    }
    if item.codes.len() == 1 && item.topic != 0 {
        return hash(&format!(
            "news/{}/{}/{}",
            item.platform, item.topic, item.codes[0]
        ));
    }
    let title: String = item
        .title
        .to_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric())
        .collect();
    if title.chars().count() < 15 {
        return hash(&item.url);
    }
    hash(&format!("news/{}/{}", item.platform, title))
}
fn ingest(db: &Connection, src: &str, i: &Item, baseline: bool, ts: i64) -> Result<()> {
    let sig = i.fingerprint();
    let old: Option<(i64, String)> = db
        .query_row(
            "SELECT event,fingerprint FROM articles WHERE url=?",
            [&i.url],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if old.as_ref().is_some_and(|o| o.1 == sig) {
        return Ok(());
    }
    let k = cluster(i, src);
    let raw = serde_json::to_string(i)?;
    let published = if i.published > 0 {
        i.published.min(ts)
    } else {
        ts
    };
    let last_ok: i64 = db.query_row("SELECT ok FROM sources WHERE id=?", [src], |r| r.get(0))?;
    let latest_cutoff = morning(day(ts) - i64::from(ts < morning(day(ts))));
    // Backdate only verifiable items from an uncovered refresh window.
    let catch_up=last_ok>0&&last_ok<latest_cutoff&&published>=last_ok&&published<latest_cutoff&&
 db.query_row("SELECT NOT EXISTS(SELECT 1 FROM briefs WHERE cutoff>?1 AND cutoff<=?1+86400 AND json_array_length(body,'$.gaps')=0)",[published],|r|r.get::<_,bool>(0))?;
    let stamp = if baseline || catch_up { published } else { ts };
    let find: Option<i64> = db
        .query_row("SELECT id FROM events WHERE cluster=?", [&k], |r| r.get(0))
        .optional()?;
    let existing = old.as_ref().map(|o| o.0).or(find);
    let search = format!(
        "{} {} {} {} {}",
        i.title,
        i.summary,
        i.platform,
        i.codes.join(" "),
        source(src).unwrap().name
    )
    .to_lowercase();
    let id = if let Some(id) = existing {
        let primary: String = db.query_row(
            "SELECT json_extract(item,'$.url') FROM events WHERE id=?",
            [id],
            |r| r.get(0),
        )?;
        if primary == i.url {
            let prev: String =
                db.query_row("SELECT item FROM events WHERE id=?", [id], |r| r.get(0))?;
            let before: Item = serde_json::from_str(&prev)?;
            if before.codes.is_empty()
                || !i.codes.is_empty()
                || !matches!(src, "android" | "apple" | "huawei")
            {
                db.execute("UPDATE events SET item=?,changed=?,version=version+1,topic=?,severity=?,platform=?,search=?,ai=NULL,seen=0 WHERE id=?",params![raw,ts,i.topic,i.severity,i.platform,search,id])?;
                db.execute("DELETE FROM codes WHERE event=?", [id])?;
                db.execute("INSERT INTO versions SELECT id,version,?,'来源修订',item FROM events WHERE id=?",params![ts,id])?;
            }
        }
        id
    } else {
        db.execute("INSERT INTO events(cluster,src,item,published,first,changed,topic,severity,platform,search) VALUES(?,?,?,?,?,?,?,?,?,?)",params![k,src,raw,published,ts,stamp,i.topic,i.severity,i.platform,search])?;
        let id = db.last_insert_rowid();
        db.execute(
            "INSERT INTO versions VALUES(?,1,?,?,?)",
            params![
                id,
                stamp,
                if baseline {
                    "首次收录"
                } else if catch_up || ts - published > 86400 {
                    "补录"
                } else {
                    "新披露"
                },
                raw
            ],
        )?;
        id
    };
    db.execute("INSERT INTO articles VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(url) DO UPDATE SET title=excluded.title,excerpt=excluded.excerpt,fingerprint=excluded.fingerprint,updated=excluded.updated",params![i.url,id,src,i.title,published,i.summary,sig,ts])?;
    for code in &i.codes {
        db.execute("INSERT OR IGNORE INTO codes VALUES(?,?)", params![id, code])?;
    }
    if !baseline && matches!(src, "android" | "apple" | "huawei") {
        let prev: Option<i64>=db.query_row("SELECT json_extract(snapshot,'$.severity') FROM versions WHERE event=? ORDER BY v DESC LIMIT 1 OFFSET 1",[id],|r|r.get(0)).optional()?;
        if i.severity == 3 && prev != Some(3) {
            add_notice(
                db,
                &format!("alert/{id}/vendor/{}", &sig[..12]),
                "厂商公告 · 确认实际利用",
                &i.title,
                settings(db)?.alerts,
            )?;
        } else if prev == Some(3) && i.severity < 3 {
            add_notice(
                db,
                &format!("alert/{id}/update/{}", &sig[..12]),
                "公告更正 · 请重新核对影响范围",
                &i.title,
                settings(db)?.alerts,
            )?;
        }
    }
    Ok(())
}
pub fn sync(db: &mut Connection, src: Source, result: Result<Batch>, ts: i64) -> Result<()> {
    let tx = db.transaction()?;
    let cfg = settings(&tx)?;
    let (ok, enabled, retry): (i64, bool, i64) = tx.query_row(
        "SELECT ok,enabled,retry FROM sources WHERE id=?",
        [src.id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    if !enabled {
        return Ok(());
    }
    let freq = if src.minutes == 15 {
        cfg.interval
    } else {
        src.minutes
    };
    match result {
        Err(err) => {
            let msg = short(&err.to_string(), 140);
            let wait = if msg.starts_with("HTTP 429") {
                let retry = msg.split_once(" / ").map(|(_, s)| s).unwrap_or("");
                retry
                    .parse::<i64>()
                    .unwrap_or_else(|_| date(retry) - ts)
                    .clamp(300, 86400 * 7)
            } else if msg.starts_with("HTTP 40") {
                21600
            } else {
                [300, 900, 3600][retry.min(2) as usize]
            };
            tx.execute(
                "UPDATE sources SET attempt=?,next=?,retry=retry+1,err=? WHERE id=?",
                params![ts, ts + wait + (ts % 19), msg, src.id],
            )?;
        }
        Ok(b) => {
            let mut schedule = ts + freq * 60 + (ts % 9);
            if src.id == "nvd" && b.nvd.is_empty() && !b.note.is_empty() {
                schedule = ts + 300
            }
            if !b.unchanged {
                let n = if src.id == "nvd" {
                    b.nvd.len()
                } else if matches!(src.id, "apple" | "android" | "huawei") {
                    b.ids.len().max(b.items.len())
                } else {
                    b.items.len()
                };
                if src.id == "kev" {
                    tx.execute("DELETE FROM kev", [])?;
                    let mut add = tx.prepare_cached("INSERT OR IGNORE INTO kev VALUES(?)")?;
                    for id in b.kev {
                        add.execute([id])?;
                    }
                }
                for (id, score) in b.nvd {
                    tx.execute(
                        "INSERT OR REPLACE INTO nvd VALUES(?,?,?)",
                        params![id, score, ts],
                    )?;
                }
                for i in &b.items {
                    ingest(&tx, src.id, i, ok == 0, ts)?;
                }
                tx.execute("UPDATE sources SET etag=?,modified=?,ids=?,latest=max(?,latest),note=?,count=? WHERE id=?",params![b.etag,b.modified,serde_json::to_string(&b.ids)?,b.latest,b.note,n,src.id])?;
                if matches!(src.id, "android" | "apple" | "huawei" | "kev") {
                    cross_check(&tx, ts, ok != 0, cfg.alerts)?;
                }
            }
            tx.execute(
                "UPDATE sources SET attempt=?,ok=?,next=?,retry=0,err='',bytes=? WHERE id=?",
                params![ts, ts, schedule, b.bytes, src.id],
            )?;
            tx.execute("INSERT INTO coverage VALUES(?,?,?) ON CONFLICT(day,src) DO UPDATE SET bytes=bytes+excluded.bytes",params![day(ts),src.id,b.bytes])?;
        }
    }
    tx.commit()?;
    Ok(())
}
fn cross_check(db: &Connection, ts: i64, notify: bool, enabled: bool) -> Result<()> {
    // Require both explicit mobile KEV scope and a matching vendor bulletin.
    let candidates=rows(db,"SELECT e.id,e.item,e.version,e.severity,e.first,group_concat(DISTINCT c.cve) AS matches
 FROM events e JOIN codes c ON e.id=c.event JOIN kev k USING(cve)
 JOIN codes v ON v.cve=c.cve JOIN events a ON a.id=v.event AND a.src IN ('android','apple','huawei')
 WHERE e.src='kev' AND e.topic>=0 AND instr(a.platform,e.platform)>0 AND e.severity<3 GROUP BY e.id",[])?;
    for row in candidates {
        let id = row["id"].as_i64().unwrap();
        let mut item: Item = serde_json::from_value(row["item"].clone())?;
        item.severity = 3;
        item.evidence = "目录与厂商印证".into();
        item.reason =
            "该编号有已知利用记录，厂商移动端公告也列出该编号。具体机型是否遭攻击仍未知。".into();
        let t = if notify {
            ts
        } else {
            row["first"].as_i64().unwrap()
        };
        db.execute("UPDATE events SET severity=3,item=?,changed=CASE WHEN ? THEN ? ELSE changed END,version=version+1,seen=0,ai=NULL WHERE id=?",params![serde_json::to_string(&item)?,notify,t,id])?;
        db.execute("INSERT INTO versions SELECT id,version,changed,'新增厂商依据',item FROM events WHERE id=?",[id])?;
        if notify {
            add_notice(
                db,
                &format!("alert/{id}/confirmed"),
                "重大风险 · 手机安全情报",
                &item.title,
                enabled,
            )?;
        }
    }
    Ok(())
}

pub fn daily(db: &mut Connection, ts: i64, recover: bool) -> Result<()> {
    let installed = pref(db, "installed")?.parse::<i64>()?;
    let first_day = day(installed) + i64::from(installed >= morning(day(installed)));
    let target = day(ts) - i64::from(ts < morning(day(ts)));
    let recent = db
        .query_row("SELECT MAX(day) FROM briefs", [], |r| {
            r.get::<_, Option<i64>>(0)
        })?
        .unwrap_or(first_day - 1);
    if recent >= target && !recover {
        return Ok(());
    }
    let tx = db.transaction()?;
    let cfg = settings(&tx)?;
    let from = (recent + 1).max(target - 364);
    let coverage=rows(&tx,"SELECT id,ok,err,note FROM sources WHERE enabled AND (ok=0 OR err!='' OR (note!='' AND id!='nvd') OR next+120<?)",[ts])?;
    let mut total = 0;
    let start = if recover {
        let earliest:i64=tx.query_row("SELECT coalesce(min(day),?1) FROM briefs WHERE day>=?1-7 AND json_array_length(body,'$.gaps')>0",[target],|r|r.get(0))?;
        from.min(earliest).max(first_day)
    } else {
        from
    };
    for d in start..=target {
        let end = morning(d);
        let begin = end - 86400;
        let existing: Option<String> = tx
            .query_row("SELECT body FROM briefs WHERE day=?", [d], |r| r.get(0))
            .optional()?;
        let mut late = false;
        if let Some(ref old) = existing {
            let v: Value = serde_json::from_str(old)?;
            if v["gaps"]
                .as_array()
                .is_none_or(|a| a.is_empty() || a.len() <= coverage.len())
            {
                continue;
            }
            late = true;
        }
        let list=rows(&tx,"SELECT e.id,e.src,v.snapshot,e.ai,v.change,v.stamp FROM versions v JOIN events e ON e.id=v.event
 WHERE e.topic>=0 AND v.stamp>=?1 AND v.stamp<?2 AND v.v=(SELECT max(x.v) FROM versions x WHERE x.event=e.id AND x.stamp>=?1 AND x.stamp<?2)
 ORDER BY json_extract(v.snapshot,'$.severity')=3 DESC,json_extract(v.snapshot,'$.topic'),json_extract(v.snapshot,'$.severity') DESC,v.stamp DESC",params![begin,end])?;
        let count = list.len();
        let urgent = list
            .iter()
            .filter(|v| v["snapshot"]["severity"] == 3)
            .count();
        let ai = list
            .iter()
            .filter(|v| v["snapshot"]["topic"] == 0 && v["snapshot"]["role"] != "AI 关联待核实")
            .count();
        let mut gaps = coverage.clone();
        if tx.query_row(
            "SELECT COUNT(*) FROM sources WHERE enabled=1 AND id!='nvd'",
            [],
            |r| r.get::<_, i64>(0),
        )? == 0
        {
            gaps.push(json!({"id":"没有启用资讯来源"}))
        }
        if ts - end > 86400 {
            gaps.push(json!({"id":"离线期间资料可能不全"}))
        }
        let body = json!({"total":count,"urgent":urgent,"ai":ai,"gaps":gaps,"late":late,"items":list.iter().take(5).map(|v|json!({"id":v["id"],"src":v["src"],"title":v["ai"]["headline_zh"].as_str().unwrap_or_else(||v["snapshot"]["title"].as_str().unwrap_or("")),"action":v["snapshot"]["action"],"url":v["snapshot"]["url"],"change":v["change"]})).collect::<Vec<_>>(),"ids":list.iter().map(|v|&v["id"]).collect::<Vec<_>>()});
        tx.execute(
            "INSERT OR REPLACE INTO briefs VALUES(?,?,?,?)",
            params![d, ts, end, body.to_string()],
        )?;
        if !late {
            total += count
        }
    }
    if from <= target {
        let title = if target > from {
            format!("手机安全简报 · 补发 {} 期", target - from + 1)
        } else if ts - morning(target) > 90 {
            "手机安全简报 · 补发".to_string()
        } else {
            "手机安全早报 · 09:00".into()
        };
        let partial = if coverage.is_empty() {
            ""
        } else {
            "，部分来源待同步"
        };
        add_notice(
            &tx,
            &format!("daily/{target}"),
            &title,
            &format!("已收录 {total} 项动态{partial}。打开查看重要变化与依据。"),
            cfg.notify,
        )?;
    }
    tx.commit()?;
    Ok(())
}
pub fn cleanup(db: &Connection, ts: i64) -> Result<()> {
    if pref(db, "cleaned")? == day(ts).to_string() {
        return Ok(());
    }
    db.execute("DELETE FROM events WHERE id IN(SELECT id FROM events WHERE star=0 AND changed<? LIMIT 500)",[ts-180*86400])?;
    db.execute(
        "UPDATE events SET ai=NULL WHERE changed<? AND NOT star",
        [ts - 30 * 86400],
    )?;
    db.execute("DELETE FROM coverage WHERE day<?", [day(ts) - 365])?;
    db.execute("DELETE FROM notices WHERE stamp<?", [ts - 365 * 86400])?;
    db.execute("DELETE FROM briefs WHERE day<?", [day(ts) - 365])?;
    db.execute("DELETE FROM usage WHERE stamp<?", [ts - 365 * 86400])?;
    put(db, "cleaned", &day(ts).to_string())?;
    db.execute_batch("PRAGMA wal_checkpoint(PASSIVE);")?;
    Ok(())
}
#[derive(Default, serde::Deserialize)]
#[serde(default)]
pub struct Query {
    pub text: String,
    pub platform: String,
    pub topic: i64,
    pub severity: i64,
    pub src: String,
    pub mode: String,
    pub sort: String,
    pub offset: i64,
    pub after: i64,
    pub before: i64,
    pub evidence: String,
    pub day_filter: i64,
    pub brief: i64,
}
pub fn view(db: &Connection, f: &Query, ts: i64) -> Result<Value> {
    let d = day(ts);
    let cfg = settings(db)?;
    let mut where_sql=" WHERE (topic>=0 OR star) AND instr(search,?1)>0 AND instr(platform,?2)>0 AND (?3<0 OR topic=?3) AND severity>=?4 AND (?5='' OR src=?5) AND changed>=?6 AND changed<?7 AND (?8='' OR json_extract(item,'$.evidence')=?8) AND (?9=0 OR (published+28800)/86400=?9) AND (?10=0 OR id IN(SELECT value FROM briefs,json_each(briefs.body,'$.ids') WHERE day=?10))".to_string();
    where_sql.push_str(match f.mode.as_str() {
        "star" => " AND star",
        "unseen" => " AND NOT seen",
        "verified" => " AND topic=0 AND json_extract(item,'$.role')!='AI 关联待核实'",
        "pending" => " AND topic=0 AND json_extract(item,'$.role')='AI 关联待核实'",
        "today" => " AND (changed+28800)/86400=(strftime('%s','now')+28800)/86400",
        _ => "",
    });
    let q = f.text.trim().to_lowercase();
    let end = if f.before == 0 { ts + 86400 } else { f.before };
    let args = params![
        q,
        f.platform,
        f.topic,
        f.severity,
        f.src,
        f.after,
        end,
        f.evidence,
        f.day_filter,
        f.brief
    ];
    let n: i64 = db.query_row(
        &format!("SELECT COUNT(*) FROM events{where_sql}"),
        args,
        |r| r.get(0),
    )?;
    let sort = match f.sort.as_str() {
        "severity" => "severity DESC,",
        "topic" => "topic,",
        "published" => "published DESC,",
        _ => "",
    };
    let list=rows(db,&format!("SELECT id,src,json_extract(item,'$.title') AS title,json_extract(item,'$.evidence') AS evidence,
 json_extract(item,'$.role') AS role,json_extract(ai,'$.headline_zh') AS zh,topic,severity,platform,changed,published,seen,star,version,
 (SELECT COUNT(*) FROM articles WHERE event=events.id) AS reports,(SELECT COUNT(*) FROM codes WHERE event=events.id) AS codes
 FROM events{where_sql} ORDER BY {sort}changed DESC,id DESC LIMIT 50 OFFSET {}",f.offset.max(0)),args)?;
    let stats=rows(db,"SELECT COUNT(*) AS total,COALESCE(sum((changed+28800)/86400=?),0) AS today,COALESCE(sum(severity>=2),0) AS major,COALESCE(sum(topic=0),0) AS ai,COALESCE(sum(star),0) AS stars,COALESCE(sum(seen=0),0) AS unread FROM events WHERE topic>=0",[d])?;
    let trend=rows(db,"SELECT (published+28800)/86400 AS d,platform,count(*) AS n FROM events WHERE topic>=0 AND published>=? GROUP BY d,platform",[(d-89)*86400-28800])?;
    let coverage = rows(
        db,
        "SELECT day,count(*) AS n,sum(bytes) AS bytes FROM coverage WHERE day>=? GROUP BY day",
        [d - 89],
    )?;
    let mut sources = rows(
        db,
        "SELECT id,enabled,attempt,ok,latest,next,count,err,note,bytes FROM sources ORDER BY rowid",
        [],
    )?;
    for s in &mut sources {
        if let Some(info) = source(s["id"].as_str().unwrap()) {
            s["url"] = json!(info.url);
            s["name"] = json!(info.name);
            s["group"] = json!(info.group);
            s["minutes"] = json!(if info.minutes == 15 {
                cfg.interval
            } else {
                info.minutes
            });
        }
    }
    let briefs=rows(db,"SELECT day,created,cutoff,json_remove(body,'$.ids') AS report FROM briefs ORDER BY day DESC LIMIT 365",[])?;
    let alerts = rows(db, "SELECT * FROM notices ORDER BY stamp DESC LIMIT 20", [])?;
    let cost=rows(db,"SELECT count(*) as calls,coalesce(sum(deep),0) AS deep,coalesce(sum(cost),0) AS cost,coalesce(sum(tin),0) AS tin,coalesce(sum(tout),0) AS tout FROM usage WHERE stamp>=?",[d*86400-28800])?;
    let month:f64=db.query_row("SELECT coalesce(sum(cost),0) FROM usage WHERE strftime('%Y-%m',stamp,'unixepoch','+8 hours')=strftime('%Y-%m',?,'unixepoch','+8 hours')",[ts],|r|r.get(0))?;
    let focus=rows(db,"SELECT id,src,coalesce(json_extract(ai,'$.headline_zh'),json_extract(item,'$.title')) AS title,severity,changed,topic FROM events WHERE topic>=0 AND changed>=? ORDER BY severity=3 DESC,topic=0 DESC,severity DESC,changed DESC LIMIT 5",[ts-86400])?;
    Ok(
        json!({"events":list,"total":n,"stats":stats[0],"trend":trend,"coverage":coverage,"sources":sources,"briefs":briefs,"notices":alerts,"config":cfg,"usage":cost[0],"month":month,"focus":focus,"day":d,"time":ts,"aiStatus":pref(db,"ai_status")?}),
    )
}
pub fn detail(db: &Connection, id: i64) -> Result<Value> {
    let mut data = rows(
        db,
        "SELECT id,src,item,ai,published,first,changed,seen,star,version FROM events WHERE id=?",
        [id],
    )?
    .pop()
    .ok_or_else(|| anyhow::anyhow!("事件已清理"))?;
    db.execute("UPDATE events SET seen=1 WHERE id=?", [id])?;
    data["reports"] = json!(rows(
        db,
        "SELECT src,title,published,url,excerpt FROM articles WHERE event=? ORDER BY published,url",
        [id]
    )?);
    data["codes"]=json!(rows(db,"SELECT c.cve,n.score, k.cve IS NOT NULL as exploited FROM codes c LEFT JOIN nvd n USING(cve) LEFT JOIN kev k USING(cve) WHERE event=? ORDER BY exploited DESC,n.score IS NOT NULL DESC,c.cve",[id])?);
    data["history"] = json!(rows(
        db,
        "SELECT v,stamp,change,snapshot FROM versions WHERE event=? ORDER BY v DESC LIMIT 30",
        [id]
    )?);
    data["related"]=json!(rows(db,"SELECT DISTINCT e.id,json_extract(e.item,'$.title') AS title,x.cve FROM codes c JOIN codes x ON c.cve=x.cve AND x.event!=?1 JOIN events e ON e.id=x.event WHERE e.topic>=0 AND c.event=?1 ORDER BY e.published DESC LIMIT 30",[id])?);
    if data["related"].as_array().unwrap().is_empty() {
        data["related"]=json!(rows(db,"SELECT id,json_extract(item,'$.title') AS title FROM events WHERE platform=? AND topic=? AND id!=? ORDER BY published DESC LIMIT 3",params![data["item"]["platform"].as_str().unwrap(),data["item"]["topic"].as_i64().unwrap(),id])?);
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn mem(ts: i64) -> Connection {
        let db = open(Path::new(":memory:")).unwrap();
        put(&db, "installed", &ts.to_string()).unwrap();
        db
    }
    fn row(db: &Connection, q: &str) -> i64 {
        db.query_row(q, [], |r| r.get(0)).unwrap()
    }
    fn article(name: &str, t: i64) -> Item {
        let mut i = Item::fresh(
            format!("iOS security bulletin · {name}"),
            format!("https://example.org/{name}"),
            "CVE-2026-12345".into(),
            t,
        );
        i.platform = "iOS".into();
        i.topic = 1;
        i.evidence = "原文".into();
        i
    }
    #[test]
    fn daily_boundary_restarts_and_catchup() {
        let end = morning(day(now()));
        let mut db = mem(end - 86400);
        for (k, t) in [("a", end - 1), ("b", end)] {
            ingest(&db, "apple", &article(k, t), false, t).unwrap();
        }
        daily(&mut db, end - 1, false).unwrap();
        assert_eq!(row(&db, "SELECT COUNT(*) FROM briefs"), 0);
        for _ in 0..3 {
            daily(&mut db, end, false).unwrap()
        }
        assert_eq!(
            row(&db, "SELECT json_extract(body,'$.total') FROM briefs"),
            1
        );
        assert_eq!(row(&db, "SELECT COUNT(*) FROM notices"), 1);
        daily(&mut db, end + 86400 * 3 + 4500, true).unwrap();
        daily(&mut db, end + 86400 * 3 + 4510, true).unwrap();
        assert_eq!(row(&db, "SELECT COUNT(*) FROM notices"), 2);
        assert_eq!(row(&db, "SELECT COUNT(*) FROM briefs"), 4);
        assert_eq!(
            row(&db, "SELECT sum(json_extract(body,'$.total')) FROM briefs"),
            2
        );
        let v = view(
            &db,
            &Query {
                brief: day(end),
                topic: -1,
                ..Default::default()
            },
            end,
        )
        .unwrap();
        assert_eq!(v["total"], 1);
    }
    #[test]
    fn late_article_backfills_one_brief() {
        let end = morning(day(now()));
        let mut db = mem(end - 8000);
        db.execute(
            "UPDATE sources SET ok=?,next=? WHERE id='apple'",
            params![end - 5000, end - 200],
        )
        .unwrap();
        daily(&mut db, end, false).unwrap();
        let batch = Batch {
            items: vec![article("arrived-late", end - 40)],
            ..Default::default()
        };
        sync(&mut db, SOURCES[1], Ok(batch), end + 100).unwrap();
        daily(&mut db, end + 100, true).unwrap();
        assert_eq!(
            row(&db, "SELECT json_extract(body,'$.total') FROM briefs"),
            1
        );
        assert_eq!(row(&db, "SELECT count(*) FROM notices"), 1);
        daily(&mut db, end + 86400, false).unwrap();
        assert_eq!(
            row(&db, "SELECT sum(json_extract(body,'$.total')) FROM briefs"),
            1
        );
    }
    #[test]
    #[ignore = "local profile on synthetic data"]
    fn query_profile() {
        let ts = now();
        let db = mem(ts);
        db.execute_batch("BEGIN;
        WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<10000)
        INSERT INTO events(id,src,cluster,item,published,first,changed,topic,severity,platform,search)
        SELECT x,'apple',x,json_object('title','测试 '||x,'evidence','厂商公告','role',''),unixepoch()-x*811,unixepoch(),unixepoch()-x*811,x%5,x%3,'iOS','ios 测试 基带 cve-2026-'||x FROM n;
        INSERT INTO articles(url,event,src) SELECT 'https://example.org/a/'||id,id,src FROM events;
        INSERT INTO articles(url,event,src) SELECT 'https://example.org/b/'||id,id,src FROM events;
        COMMIT;").unwrap();
        let mut times = Vec::new();
        for i in 0..100 {
            let f = Query {
                text: ["测试", "基带", "cve-2026-1234", "未命中", ""][i % 5].into(),
                topic: -1,
                after: ts - 90 * 86400,
                severity: (i % 3) as i64,
                ..Default::default()
            };
            let start = std::time::Instant::now();
            let data = view(&db, &f, ts).unwrap();
            assert!(data["events"].as_array().unwrap().len() <= 50);
            times.push(start.elapsed().as_micros());
        }
        times.sort();
        println!(
            "100 SQLite snapshots / memory database: median {} us, P95 {} us, max {} us",
            times[49], times[94], times[99]
        );
    }
    #[test]
    fn first_launch_no_fake_history() {
        let t = morning(day(now())) + 200;
        let mut db = mem(t);
        daily(&mut db, t, true).unwrap();
        assert_eq!(row(&db, "SELECT count(*) FROM briefs"), 0)
    }
    #[test]
    fn dedup_revisions_and_retention() {
        let t = now();
        let db = mem(t - 100);
        for n in 0..8 {
            let i = article(&n.to_string(), t);
            for _ in 0..2 {
                ingest(&db, "thn", &i, false, t).unwrap()
            }
        }
        assert_eq!(row(&db, "SELECT COUNT(*) FROM events"), 1);
        assert_eq!(row(&db, "SELECT COUNT(*) FROM articles"), 8);
        let mut original = article("0", t);
        original.summary = "更正".into();
        ingest(&db, "thn", &original, false, t + 1).unwrap();
        assert_eq!(row(&db, "SELECT COUNT(*) FROM versions"), 2);
        ingest(&db, "apple", &article("vendor", t), false, t).unwrap();
        assert_eq!(row(&db, "SELECT COUNT(*) FROM events"), 2);
        db.execute("UPDATE events SET star=1 WHERE src='apple'", [])
            .unwrap();
        cleanup(&db, t + 200 * 86400).unwrap();
        assert_eq!(row(&db, "SELECT COUNT(*) FROM events"), 1);
        assert_eq!(row(&db, "SELECT COUNT(*) FROM articles"), 1)
    }
    #[test]
    fn independent_mobile_evidence_required() {
        let t = now();
        let db = mem(t);
        let mut k = article("kev", t);
        k.severity = 2;
        ingest(&db, "kev", &k, false, t).unwrap();
        db.execute("INSERT INTO kev VALUES('CVE-2026-12345')", [])
            .unwrap();
        cross_check(&db, t, true, true).unwrap();
        assert_eq!(row(&db, "SELECT COUNT(*) FROM notices"), 0);
        ingest(&db, "apple", &article("vendor", t), false, t).unwrap();
        cross_check(&db, t + 1, true, true).unwrap();
        cross_check(&db, t + 2, true, true).unwrap();
        assert_eq!(row(&db, "SELECT COUNT(*) FROM notices"), 1);
    }
    #[test]
    fn healthy_unchanged_rate_limited_and_error_do_not_delete() {
        let t = now();
        let mut db = mem(t);
        let src = SOURCES[1];
        sync(
            &mut db,
            src,
            Ok(Batch {
                items: vec![article("apple", t)],
                etag: "ok".into(),
                ..Default::default()
            }),
            t,
        )
        .unwrap();
        sync(
            &mut db,
            src,
            Ok(Batch {
                unchanged: true,
                ..Default::default()
            }),
            t + 1,
        )
        .unwrap();
        sync(&mut db, src, Err(anyhow::anyhow!("HTTP 429 / 900")), t + 2).unwrap();
        assert!(row(&db, "SELECT next FROM sources WHERE id='apple'") >= t + 902);
        assert_eq!(row(&db, "SELECT ok FROM sources WHERE id='apple'"), t + 1);
        assert_eq!(row(&db, "SELECT count(*) FROM events"), 1);
    }
    #[test]
    fn local_search_special_chars_and_cve() {
        let t = now();
        let db = mem(t);
        let mut a = article("foo", t);
        a.summary = "鸿蒙 手机基带".into();
        ingest(&db, "huawei", &a, false, t).unwrap();
        for term in ["鸿蒙", "基带", "CVE-2026-12345"] {
            assert_eq!(
                view(
                    &db,
                    &Query {
                        text: term.into(),
                        topic: -1,
                        ..Default::default()
                    },
                    t
                )
                .unwrap()["total"],
                1
            )
        }
        assert_eq!(
            view(
                &db,
                &Query {
                    text: "' OR 1=1 --".into(),
                    topic: -1,
                    ..Default::default()
                },
                t
            )
            .unwrap()["total"],
            0
        )
    }
}
