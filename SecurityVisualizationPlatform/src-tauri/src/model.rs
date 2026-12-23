use chrono::{DateTime, NaiveDate, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::LazyLock;
use url::Url;
pub fn now() -> i64 {
    Utc::now().timestamp()
}
pub fn day(ts: i64) -> i64 {
    (ts + 28800).div_euclid(86400)
}
pub fn morning(d: i64) -> i64 {
    d * 86400 + 3600
}
pub fn iso(ts: i64) -> String {
    DateTime::from_timestamp(ts + 28800, 0)
        .unwrap_or_default()
        .format("%Y-%m-%d")
        .to_string()
}
pub fn date(s: &str) -> i64 {
    let v = s.trim();
    if let Ok(t) = DateTime::parse_from_rfc3339(v).or_else(|_| DateTime::parse_from_rfc2822(v)) {
        return t.timestamp();
    }
    for fmt in [
        "%Y-%m-%d",
        "%Y年%m月%d日",
        "%B %e, %Y",
        "%b %e, %Y",
        "%d %b %Y",
    ] {
        if let Ok(t) = NaiveDate::parse_from_str(
            &v.replace(" 年 ", "年")
                .replace(" 月 ", "月")
                .replace(" 日", "日"),
            fmt,
        ) {
            return t.and_hms_opt(0, 0, 0).unwrap().and_utc().timestamp();
        }
    }
    0
}
pub fn hash(s: &str) -> String {
    format!("{:x}", Sha256::digest(s.as_bytes()))
}
pub fn short(s: &str, n: usize) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(n)
        .collect()
}
pub fn public_url(s: &str) -> Option<String> {
    let mut u = Url::parse(s).ok()?;
    if u.scheme() != "https"
        || u.port().is_some()
        || !u.username().is_empty()
        || u.password().is_some()
        || !u.domain()?.contains('.')
        || u.domain()?.ends_with(".local")
        || s.len() > 2048
    {
        return None;
    }
    u.set_fragment(None);
    if u.query().is_some() {
        let pairs = u
            .query_pairs()
            .filter(|(k, _)| !k.starts_with("utm_") && k != "fbclid" && k != "gclid")
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect::<Vec<_>>();
        u.set_query(None);
        if !pairs.is_empty() {
            u.query_pairs_mut().extend_pairs(pairs);
        }
    }
    Some(u.into())
}
pub static CVE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bCVE-\d{4}-\d{4,8}\b").unwrap());
pub fn codes(s: &str) -> Vec<String> {
    let mut ids: Vec<_> = CVE
        .find_iter(s)
        .take(2000)
        .map(|m| m.as_str().to_uppercase())
        .collect();
    ids.sort();
    ids.dedup();
    ids
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Item {
    pub title: String,
    pub url: String,
    pub summary: String,
    pub published: i64,
    pub platform: String,
    pub codes: Vec<String>,
    pub topic: i64,
    pub severity: i64,
    pub role: String,
    pub evidence: String,
    pub reason: String,
    pub action: String,
}
impl Item {
    pub fn fresh(title: String, url: String, summary: String, published: i64) -> Self {
        let codes = codes(&format!("{title} {summary}"));
        Self {
            title: short(&title, 260),
            summary: short(&summary, 520),
            url,
            published,
            codes,
            ..Default::default()
        }
    }
    pub fn fingerprint(&self) -> String {
        hash(&format!(
            "{}|{}|{:?}|{}|{}",
            self.title, self.summary, self.codes, self.severity, self.platform
        ))
    }
}
pub fn platforms(s: &str) -> String {
    static IOS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(?:ios|ipados|iphone|imessage|ipod)(?:\b|[0-9])|苹果手机|(?-u:\bios\b)")
            .unwrap()
    });
    static ANDROID: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)android|安卓|google pixel|samsung galaxy|google play store|pixel phone|one ui|高通骁龙").unwrap()
    });
    let mut p = vec![];
    let cisco =
        s.to_lowercase().contains("cisco ios") || s.contains("IOS XE") || s.contains("IOS XR");
    if ANDROID.is_match(s) {
        p.push("Android")
    }
    if !cisco && (IOS.is_match(s) || s.to_ascii_lowercase().contains("iphone")) {
        p.push("iOS")
    }
    if s.contains("鸿蒙") || s.to_lowercase().contains("harmonyos") {
        p.push("HarmonyOS")
    }
    p.join(" / ")
}
fn any(s: &str, words: &[&str]) -> bool {
    words.iter().any(|w| s.contains(w))
}
pub fn classify(mut i: Item, src: &str) -> Option<Item> {
    let full = format!("{} {}", i.title, i.summary);
    let t = full.to_lowercase();
    i.platform = platforms(&full);
    let headline = i.title.to_lowercase();
    if any(
        &headline,
        &[
            "recap:",
            "weekly digest",
            "weekly roundup",
            "本周汇总",
            "一周回顾",
        ],
    ) {
        return None;
    }
    if src == "google"
        && platforms(&headline).is_empty()
        && !any(&headline, &["phone", "mobile", "android", "pixel"])
    {
        return None;
    }
    let mobile = any(
        &t,
        &[
            "手机",
            "移动端",
            "移动设备",
            "移动应用",
            "手机基带",
            "smartphone",
            "mobile device",
            "mobile app",
            "mobile phone",
            "mobile malware",
            "mobile security",
            "smart phone",
            "cellular modem",
            "baseband processor",
            "qualcomm snapdragon",
        ],
    );
    if i.platform.is_empty() {
        if !mobile {
            return None;
        }
        i.platform = "移动端".into()
    }
    let chip = any(
        &t,
        &[
            "baseband",
            "qualcomm",
            "基带",
            "芯片",
            "firmware",
            "固件",
            "chipset",
            "mediatek",
            "驱动",
            "snapdragon",
        ],
    );
    let malware = any(
        &t,
        &[
            "malware",
            "spyware",
            "backdoor",
            "infected",
            "ip address leak",
            "ip 地址泄露",
            "ip地址泄露",
            "ip address",
            "隐私泄漏",
            "trojan",
            "stalkerware",
            "stealer",
            "phishing",
            "恶意软件",
            "木马",
            "间谍",
            "恶意应用",
            "隐私泄露",
            "短信诈骗",
        ],
    );
    let vuln = !i.codes.is_empty()
        || any(
            &t,
            &[
                "vulnerab",
                "zero-day",
                "0-day",
                "0day",
                "exploit",
                "漏洞",
                "攻破",
                "security update",
                "security patch",
                "安全更新",
                "提权",
                "越狱",
                "jailbreak",
                "sandbox escape",
                "内核缺陷",
            ],
        );
    let defensive = any(
        &t,
        &[
            "privacy",
            "security",
            "防御",
            "detection",
            "隐私",
            "检测",
            "安全",
            "encryption",
            "threat",
            "fraud",
            "攻击",
            "attack",
            "defense",
            "defence",
            "pin",
            "密码",
        ],
    );
    if !vuln && !malware && !chip && !defensive {
        return None;
    }
    static AI: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?i)(?-u:\b(?:ai|llms?|chatgpt|claude|gemini|gpt|big sleep)\b)|人工智能|大模型",
        )
        .unwrap()
    });
    static ROLE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(?:ai|llms?|big sleep|人工智能|大模型|claude|gemini)(?:-assisted|辅助|协助|帮助|独立| autonomously| helped|.{0,18})\s*(?:discovered|finds?|found|identified|uncovered|发现|找出|检测出)|(?:discovered|found|identified|发现).{0,25}(?:using|by|with|借助).{0,12}(?:ai|llm|big sleep|大模型)").unwrap()
    });
    let primary = matches!(src, "zero" | "google" | "arxiv");
    let ai = AI.is_match(&full)
        && (vuln
            || any(
                &t,
                &[
                    "手机pin",
                    "手机密码",
                    "phone pin",
                    "passcode",
                    "screen lock",
                ],
            ))
        && (AI.is_match(&i.title) || ROLE.is_match(&full));
    i.role = if ai
        && primary
        && ROLE.is_match(&full)
        && !any(
            &t,
            &[
                "not discovered",
                "not found",
                "并未发现",
                "没有发现",
                "未能发现",
            ],
        ) {
        "辅助发现 · 一手披露"
    } else if ai {
        "AI 关联待核实"
    } else {
        ""
    }
    .into();
    i.topic = if ai {
        0
    } else if malware {
        3
    } else if chip {
        2
    } else if vuln {
        1
    } else {
        4
    };
    i.evidence = match src {
        "arxiv" => "预印本",
        "zero" => "研究原文",
        "google" => "厂商发布",
        _ => "单一报道",
    }
    .into();
    i.severity = if vuln
        && any(
            &t,
            &[
                "zero-day",
                "0-day",
                "actively exploited",
                "在野利用",
                "高危漏洞",
                "严重漏洞",
                "零日",
                "critical vulnerability",
            ],
        ) {
        2
    } else if vuln || malware || chip {
        1
    } else {
        0
    };
    i.reason = if ai {
        "请区分 AI 辅助研究、受控演示和实际攻击。报道中的 AI 作用仍需核实。"
    } else if malware {
        "来源涉及移动应用或用户侧威胁，具体影响以原文为准。"
    } else if chip {
        "涉及移动硬件或固件，请核对实际适用的机型与组件。"
    } else if vuln {
        "公开材料涉及移动安全问题，尚未独立确认实际利用范围。"
    } else {
        "移动端安全或防御研究。"
    }
    .into();
    i.action = if malware {
        "核实应用来源及权限，查看官方处置建议。"
    } else {
        "对照原文核对适用范围，优先参考厂商安全更新。"
    }
    .into();
    Some(i)
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub interval: i64,
    pub notify: bool,
    pub alerts: bool,
    pub autostart: bool,
    pub light: bool,
    pub endpoint: String,
    pub model: String,
    pub deep_model: String,
    pub auto_ai: bool,
    pub cap: i64,
    pub deep_cap: i64,
    pub in_price: f64,
    pub out_price: f64,
    pub budget: f64,
    pub monthly: f64,
    pub share: Vec<String>,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            interval: 15,
            notify: true,
            alerts: true,
            autostart: false,
            light: false,
            endpoint: "https://api.openai.com/v1".into(),
            model: String::new(),
            deep_model: String::new(),
            auto_ai: false,
            cap: 20,
            deep_cap: 5,
            in_price: 0.,
            out_price: 0.,
            budget: 0.,
            monthly: 0.,
            share: vec![],
        }
    }
}
#[derive(Clone, Copy)]
pub struct Source {
    pub id: &'static str,
    pub name: &'static str,
    pub url: &'static str,
    pub minutes: i64,
    pub group: &'static str,
}
pub const SOURCES: [Source; 11] = [
    Source {
        id: "android",
        name: "Android 安全公告",
        url: "https://source.android.com/docs/security/bulletin/asb-overview",
        minutes: 60,
        group: "厂商公告",
    },
    Source {
        id: "apple",
        name: "Apple 安全性发布",
        url: "https://support.apple.com/zh-cn/100100",
        minutes: 60,
        group: "厂商公告",
    },
    Source {
        id: "huawei",
        name: "华为安全更新",
        url: "https://consumer.huawei.com/cn/support/bulletin/",
        minutes: 60,
        group: "厂商公告",
    },
    Source {
        id: "kev",
        name: "CISA KEV",
        url: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        minutes: 60,
        group: "漏洞数据库",
    },
    Source {
        id: "nvd",
        name: "NVD CVE",
        url: "https://services.nvd.nist.gov/rest/json/cves/2.0",
        minutes: 120,
        group: "元数据补充",
    },
    Source {
        id: "zero",
        name: "Google Project Zero",
        url: "https://projectzero.google/feed.xml",
        minutes: 15,
        group: "安全研究",
    },
    Source {
        id: "google",
        name: "Google Safety & Security",
        url: "https://blog.google/innovation-and-ai/technology/safety-security/rss/",
        minutes: 60,
        group: "安全研究",
    },
    Source {
        id: "thn",
        name: "The Hacker News",
        url: "https://feeds.feedburner.com/TheHackersNews",
        minutes: 15,
        group: "国际媒体",
    },
    Source {
        id: "bc",
        name: "BleepingComputer",
        url: "https://www.bleepingcomputer.com/feed/",
        minutes: 15,
        group: "国际媒体",
    },
    Source {
        id: "free",
        name: "FreeBuf",
        url: "https://www.freebuf.com/feed",
        minutes: 15,
        group: "国内媒体",
    },
    Source {
        id: "arxiv",
        name: "arXiv · cs.CR",
        url: "https://rss.arxiv.org/rss/cs.CR",
        minutes: 360,
        group: "预印本",
    },
];
pub fn source(id: &str) -> Option<Source> {
    SOURCES.iter().find(|s| s.id == id).copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mobile_scope() {
        for t in [
            "Cisco IOS Cross-site Vulnerability",
            "FortiOS vulnerability",
            "Mobile AI photo editor",
            "Weekly Recap: iPhone spyware, AI, Windows 0-day",
            "Security of baseband waveforms",
        ] {
            assert!(
                classify(
                    Item::fresh(t.into(), String::new(), String::new(), 0),
                    "thn"
                )
                .is_none(),
                "{t}"
            )
        }
        let i = classify(
            Item::fresh(
                "AI discovered an Android vulnerability".into(),
                String::new(),
                String::new(),
                0,
            ),
            "zero",
        )
        .unwrap();
        assert_eq!(i.topic, 0);
        assert!(i.role.contains("辅助发现"));
        assert_ne!(i.severity, 3);
        assert_eq!(platforms("iOS 和 Android"), "Android / iOS");
    }
    #[test]
    fn time_and_urls() {
        assert_eq!(date("2026 年 12 月 14 日"), date("2026-12-14"));
        assert_eq!(day(morning(101)), 101);
        assert_eq!(morning(101) % 86400, 3600);
        for u in [
            "http://test.com",
            "https://test:secret@host.com",
            "javascript:alert()",
            "file:///tmp/x",
            "https://127.0.0.1",
        ] {
            assert!(public_url(u).is_none())
        }
    }
}
