use crate::model::*;
use anyhow::{anyhow, ensure, Result};
use regex::Regex;
use reqwest::{blocking::Client, header};
use scraper::{Html, Selector};
use serde_json::Value;
use std::{collections::HashSet, io::Read, time::Duration};
use url::Url;

#[derive(Default, Debug)]
pub struct Batch {
    pub items: Vec<Item>,
    pub latest: i64,
    pub etag: String,
    pub modified: String,
    pub bytes: i64,
    pub unchanged: bool,
    pub note: String,
    pub nvd: Vec<(String, String)>,
    pub ids: Vec<String>,
    pub kev: Vec<String>,
}
#[derive(Default)]
pub struct Cursor {
    pub etag: String,
    pub modified: String,
    pub last: i64,
    pub seen: Vec<String>,
    pub pending: Vec<String>,
}
pub fn client() -> Result<Client> {
    Ok(Client::builder()
        .user_agent("SecurityBriefDesktop/0.1 (Windows x64; public feeds)")
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(20))
        .pool_max_idle_per_host(1)
        .pool_idle_timeout(Duration::from_secs(30))
        .build()?)
}
fn request(
    c: &Client,
    url: &str,
    cursor: Option<&Cursor>,
    out: &mut Batch,
) -> Result<Option<String>> {
    let mut req = c.get(url);
    if let Some(cur) = cursor {
        if !cur.etag.is_empty() {
            req = req.header(header::IF_NONE_MATCH, &cur.etag)
        }
        if !cur.modified.is_empty() {
            req = req.header(header::IF_MODIFIED_SINCE, &cur.modified)
        }
    }
    let mut r = req
        .send()
        .map_err(|e| {
            if e.is_timeout() {
                "连接超时"
            } else {
                "连接或证书校验失败"
            }
        })
        .map_err(|s| anyhow!(s))?;
    let status = r.status().as_u16();
    let get = |name: &str| {
        r.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned()
    };
    if status == 304 && cursor.is_some() {
        out.unchanged = true;
        return Ok(None);
    }
    if status == 429 {
        return Err(anyhow!("HTTP 429 / {}", get("retry-after")));
    }
    ensure!(status == 200, "HTTP {}", status);
    if cursor.is_some() {
        out.etag = get("etag");
        out.modified = get("last-modified")
    }
    let max = if url.contains("cisa.gov/") {
        8388608
    } else {
        4194304
    };
    let mut buf = vec![];
    (&mut r)
        .take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|_| anyhow!("读取失败"))?;
    out.bytes += buf.len() as i64;
    ensure!(buf.len() as u64 <= max, "响应超过限制");
    Ok(Some(
        String::from_utf8(buf).map_err(|_| anyhow!("非 UTF-8 响应"))?,
    ))
}
fn text(html: &str) -> String {
    let fr = Html::parse_fragment(html);
    let t = fr.root_element().text().collect::<Vec<_>>().join(" ");
    short(&t, 1800)
}
fn feed(src: Source, xml: &str, b: &mut Batch) -> Result<()> {
    let doc = roxmltree::Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            nodes_limit: 100000,
            ..Default::default()
        },
    )
    .map_err(|_| anyhow!("订阅 XML 解析异常"))?;
    ensure!(
        matches!(doc.root_element().tag_name().name(), "rss" | "feed" | "RDF"),
        "未返回有效订阅"
    );
    let mut valid = 0;
    for el in doc
        .descendants()
        .filter(|e| e.has_tag_name("item") || e.has_tag_name("entry"))
        .take(500)
    {
        let val = |tags: &[&str]| -> String {
            for name in tags {
                if let Some(n) = el.children().find(|v| v.has_tag_name(*name)) {
                    let s = n.text().unwrap_or("").trim();
                    if !s.is_empty() {
                        return s.into();
                    }
                }
            }
            String::new()
        };
        let title = val(&["title"]);
        let mut link = el
            .children()
            .filter(|e| {
                e.has_tag_name("link") && e.attribute("rel").unwrap_or("alternate") == "alternate"
            })
            .find_map(|v| v.attribute("href"))
            .map(String::from)
            .unwrap_or_else(|| val(&["link", "id", "guid"]));
        if let Some(path) = link.strip_prefix("http://") {
            link = format!("https://{path}")
        }
        let Some(link) = public_url(&link) else {
            continue;
        };
        if title.is_empty() {
            continue;
        }
        valid += 1;
        let stamp = date(&val(&["published", "pubDate", "date", "updated"]));
        if stamp > now() + 86400 {
            continue;
        }
        b.latest = b.latest.max(stamp);
        b.ids.push(hash(&link));
        let excerpt = text(&val(&["description", "summary", "content", "encoded"]));
        let item = Item::fresh(title, link, excerpt, stamp);
        if stamp > 0 && stamp < now() - 180 * 86400 {
            continue;
        }
        if let Some(i) = classify(item, src.id) {
            b.items.push(i)
        }
    }
    ensure!(valid > 0, "订阅为空或条目结构已变");
    Ok(())
}
fn parse_kev(data: &str, b: &mut Batch) -> Result<()> {
    let json: Value = serde_json::from_str(data)?;
    let entries = json["vulnerabilities"]
        .as_array()
        .ok_or_else(|| anyhow!("KEV 数据结构变化"))?;
    ensure!(!entries.is_empty(), "KEV 列表为空");
    b.latest = date(json["dateReleased"].as_str().unwrap_or(""));
    for v in entries {
        let id = v["cveID"].as_str().unwrap_or("");
        if !CVE.is_match(id) {
            continue;
        }
        b.kev.push(id.to_string());
        let title = v["vulnerabilityName"].as_str().unwrap_or("");
        let p = v["product"].as_str().unwrap_or("");
        let platform = platforms(&format!("{p} {title}"));
        let published = date(v["dateAdded"].as_str().unwrap_or(""));
        if platform.is_empty() || published < now() - 180 * 86400 {
            continue;
        }
        let mut item=Item::fresh(format!("{platform} · {id} 已列入 CISA 已知利用目录"),format!("https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={id}"),format!("{title}。目录产品字段为 {p}。"),published);
        item.platform = platform;
        item.topic = 1;
        item.severity = 2;
        item.evidence = "官方目录".into();
        item.reason = "CISA 已收录，不能据此推断特定机型遭到攻击。".into();
        item.action = "请核对厂商公告、受影响版本和修复状态。".into();
        b.items.push(item);
    }
    ensure!(!b.kev.is_empty(), "KEV 标识缺失");
    Ok(())
}
fn catalog(src: Source, html: &str) -> Result<Vec<Item>> {
    let mut items = vec![];
    if src.id == "huawei" {
        let re =
            Regex::new(r"https://consumer\.huawei\.com/cn/support/bulletin/(20\d\d)/(\d{1,2})/")?;
        for cap in re.captures_iter(html) {
            let stamp = date(&format!("{}-{}-01", &cap[1], &cap[2]));
            if stamp > 0 && stamp <= now() {
                items.push(Item::fresh(
                    format!("华为手机安全更新 · {} 年 {} 月", &cap[1], &cap[2]),
                    cap[0].to_owned(),
                    "厂商月度公告，日期按公告所属月份归档。".into(),
                    stamp,
                ))
            }
        }
    } else {
        let doc = Html::parse_document(html);
        let link = Selector::parse("a[href]").unwrap();
        let row = Selector::parse("table tr").unwrap();
        let td = Selector::parse("td").unwrap();
        let root = Url::parse(src.url)?;
        for tr in doc.select(&row) {
            let Some(a) = tr.select(&link).next() else {
                continue;
            };
            let name = a.text().collect::<String>().trim().to_string();
            let Ok(url) = root.join(a.value().attr("href").unwrap_or("")) else {
                continue;
            };
            if url.origin() != root.origin() {
                continue;
            }
            let cols: Vec<_> = tr
                .select(&td)
                .map(|v| short(&v.text().collect::<Vec<_>>().join(" "), 220))
                .collect();
            if src.id == "apple"
                && name.starts_with("iOS ")
                && cols.len() >= 3
                && url.path().starts_with("/zh-cn/")
            {
                let stamp = date(cols.last().unwrap());
                items.push(Item::fresh(
                    format!("Apple 安全更新 · {name}"),
                    url.to_string(),
                    format!("适用设备按厂商列表核对。{}", cols[1]),
                    stamp,
                ));
            } else if src.id == "android"
                && url.path().starts_with("/docs/security/bulletin/20")
                && cols.len() >= 3
            {
                let end = url
                    .path_segments()
                    .and_then(|mut a| a.next_back())
                    .unwrap_or("");
                let stamp = date(&cols[2]).max(date(end));
                if date(end) > 0 && stamp <= now() {
                    items.push(Item::fresh(
                        format!("Android 安全公告 · {}", &end[..7]),
                        url.to_string(),
                        format!("厂商公布的安全补丁级别为 {}。", cols.last().unwrap()),
                        stamp,
                    ))
                }
            }
        }
    }
    ensure!(!items.is_empty(), "未识别公告目录");
    items.sort_by_key(|i| std::cmp::Reverse(i.published));
    let mut seen = HashSet::new();
    items.retain(|i| seen.insert(i.url.clone()) && i.published >= now() - 180 * 86400);
    items.truncate(if src.id == "apple" { 6 } else { 3 });
    ensure!(!items.is_empty(), "近期公告日期解析失败");
    for i in &mut items {
        i.topic = 1;
        i.severity = 1;
        i.platform = match src.id {
            "apple" => "iOS",
            "android" => "Android",
            _ => "华为手机",
        }
        .into();
        i.evidence = "厂商公告".into();
        i.reason = "已确认厂商发布更新。各漏洞影响范围需分别核对。".into();
        i.action = "打开官方公告核对机型、版本与补丁级别。".into()
    }
    Ok(items)
}
fn enrich(i: &mut Item, id: &str, s: &str) -> Result<()> {
    let doc = Html::parse_document(s);
    let root = ["article", ".bulletin-content", "main", "body"]
        .iter()
        .find_map(|css| doc.select(&Selector::parse(css).unwrap()).next())
        .ok_or_else(|| anyhow!("公告详情为空"))?;
    let body = short(&root.text().collect::<Vec<_>>().join(" "), 300000);
    i.codes = codes(&body);
    if id == "huawei"
        && body
            .split("CVE-")
            .skip(1)
            .any(|v| v.contains("HarmonyOS") || v.contains("鸿蒙"))
    {
        i.platform = "HarmonyOS".into()
    }
    if !i.codes.is_empty() {
        i.summary = format!("本页列出 {} 个 CVE。{}", i.codes.len(), i.summary);
        let t = body.to_lowercase();
        if (id == "apple" || id == "android")
            && [
                "may have been exploited",
                "may be under limited",
                "may be under targeted",
                "has been exploited",
                "可能已被利用",
                "可能已遭到利用",
            ]
            .iter()
            .any(|phrase| t.contains(phrase))
        {
            i.severity = 2;
            i.reason = "公告提到可能存在实际利用，具体漏洞、平台与版本请逐项核实。".into();
        }
        if [
            "has been actively exploited in the wild",
            "is being actively exploited in the wild",
            "确认已在实际攻击中被利用",
            "已确认该漏洞在野利用",
        ]
        .iter()
        .any(|p| t.contains(p))
        {
            i.severity = 3;
            i.reason = "厂商公告明确提及实际利用，请核对公告具体条目和所涉系统版本。".into();
        }
    } else {
        ensure!(
            body.contains("security") || body.contains("安全"),
            "详情结构异常"
        )
    }
    Ok(())
}
fn nvd(data: &str, b: &mut Batch) -> Result<()> {
    let v: Value = serde_json::from_str(data)?;
    let list = v["vulnerabilities"]
        .as_array()
        .ok_or_else(|| anyhow!("NVD 返回格式异常"))?;
    for e in list {
        let c = &e["cve"];
        let id = c["id"].as_str().unwrap_or("");
        if !CVE.is_match(id) {
            continue;
        }
        let mut label = "未列出评分".into();
        for k in ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30"] {
            let score = &c["metrics"][k][0]["cvssData"];
            if let Some(val) = score["baseScore"].as_f64() {
                label = format!(
                    "CVSS {} · {:.1}",
                    score["version"].as_str().unwrap_or(""),
                    val
                );
                break;
            }
        }
        b.latest = b.latest.max(date(&format!(
            "{}Z",
            c["lastModified"]
                .as_str()
                .unwrap_or("")
                .trim_end_matches('Z')
        )));
        b.nvd.push((id.into(), label));
    }
    Ok(())
}
pub fn collect(client: &Client, src: Source, cur: Cursor) -> Result<Batch> {
    let mut b = Batch::default();
    if src.id == "nvd" {
        if cur.pending.is_empty() {
            b.note = "暂无待补充的编号".into();
            return Ok(b);
        }
        let url = format!("{}?cveIds={}", src.url, cur.pending.join(","));
        let raw = request(client, &url, None, &mut b)?.unwrap();
        nvd(&raw, &mut b)?;
        for id in cur.pending {
            if !b.nvd.iter().any(|v| v.0 == id) {
                b.nvd.push((id, "NVD 暂无记录".into()))
            }
        }
        return Ok(b);
    }
    let catalog_source = matches!(src.id, "apple" | "huawei" | "android");
    let force = catalog_source && day(now()) > day(cur.last);
    let Some(raw) = request(
        client,
        src.url,
        if force { None } else { Some(&cur) },
        &mut b,
    )?
    else {
        return Ok(b);
    };
    match src.id {
        "kev" => parse_kev(&raw, &mut b)?,
        "apple" | "huawei" | "android" => {
            let mut items = catalog(src, &raw)?;
            for i in &mut items {
                b.latest = b.latest.max(i.published);
                let uid = hash(&i.url);
                b.ids.push(uid.clone());
                if cur.seen.contains(&uid) && (!force || i.published < now() - 45 * 86400) {
                    continue;
                }
                let detail = request(client, &i.url, None, &mut b)
                    .and_then(|s| enrich(i, src.id, &s.unwrap()));
                if detail.is_err() {
                    b.note = "部分详情未能核验，稍后重试".into();
                    b.etag.clear();
                    b.modified.clear();
                    b.ids.pop();
                    if cur.seen.contains(&uid) {
                        continue;
                    }
                }
                b.items.push(i.clone());
            }
        }
        _ => {
            feed(src, &raw, &mut b)?;
            if !cur.seen.is_empty() && !b.ids.iter().any(|id| cur.seen.contains(id)) {
                b.note = format!("订阅未衔接，{} 以来可能缺失", iso(cur.last))
            }
        }
    }
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_changed_feed() {
        for xml in [
            "<html>blocked</html>",
            "<rss/>",
            "<feed><entry><title>x</title></entry></feed>",
            "not xml",
        ] {
            assert!(feed(SOURCES[7], xml, &mut Batch::default()).is_err())
        }
    }
    #[test]
    fn feed_is_defensive() {
        let mut b = Batch::default();
        feed(SOURCES[7],r#"<rss><channel><item><title>FortiOS vulnerability</title><link>https://example.org/1</link></item><item><title>iOS security update</title><link>https://example.org/2?utm_source=x</link></item><item><title>Android patch</title><link>javascript:void(0)</link></item></channel></rss>"#,&mut b).unwrap();
        assert_eq!(b.items.len(), 1);
        assert_eq!(b.items[0].url, "https://example.org/2");
    }
    #[test]
    #[ignore = "requires external HTTPS"]
    fn probe() {
        let c = client().unwrap();
        for part in SOURCES.chunks(3) {
            std::thread::scope(|scope| {
                for &s in part {
                    let c = &c;
                    scope.spawn(move || {
                        let mut cur = Cursor::default();
                        if s.id == "nvd" {
                            cur.pending = vec!["CVE-2023-41064".into()]
                        }
                        match collect(c, s, cur) {
                            Ok(out) => println!(
                                "{}: count={} latest={} kb={} metadata={} note={} first={:?}",
                                s.id,
                                out.items.len(),
                                iso(out.latest),
                                out.bytes / 1024,
                                out.nvd.len(),
                                out.note,
                                out.items.first().map(|i| (
                                    &i.platform,
                                    i.codes.len(),
                                    short(&i.title, 68)
                                ))
                            ),
                            Err(e) => println!("{}: failed {e}", s.id),
                        }
                    });
                }
            });
        }
    }
}
