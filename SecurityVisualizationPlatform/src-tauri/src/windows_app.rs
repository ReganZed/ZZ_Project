use crate::model::{hash, public_url};
use anyhow::{anyhow, ensure, Result};
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Manager, WebviewWindowBuilder,
};
use windows::{
    core::{IInspectable, HSTRING, PCWSTR, PWSTR},
    Data::Xml::Dom::XmlDocument,
    Foundation::TypedEventHandler,
    Win32::{Security::Credentials::*, UI::Shell::ShellExecuteW},
    UI::Notifications::{NotificationSetting, ToastNotification, ToastNotificationManager},
};
use winreg::{enums::HKEY_CURRENT_USER, RegKey};

pub fn key_name(base: &str) -> String {
    format!("MobileSecurityBrief/{}", hash(base))
}
pub fn credential(name: &str) -> Option<String> {
    let mut ptr = std::ptr::null_mut();
    unsafe {
        CredReadW(&HSTRING::from(name), CRED_TYPE_GENERIC, None, &mut ptr).ok()?;
        let c = &*ptr;
        let result = if c.CredentialBlobSize == 0 {
            None
        } else {
            String::from_utf8(
                std::slice::from_raw_parts(c.CredentialBlob, c.CredentialBlobSize as usize)
                    .to_vec(),
            )
            .ok()
        };
        CredFree(ptr.cast());
        result
    }
}
pub fn save_credential(name: &str, key: &str) -> Result<()> {
    ensure!(
        !key.is_empty() && key.len() <= 2400 && key.bytes().all(|b| b.is_ascii_graphic()),
        "密钥格式不正确"
    );
    let mut target: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut blob = key.as_bytes().to_vec();
    let c = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: PWSTR(target.as_mut_ptr()),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        CredentialBlob: blob.as_mut_ptr(),
        CredentialBlobSize: blob.len() as u32,
        ..Default::default()
    };
    let r = unsafe { CredWriteW(&c, 0) };
    blob.fill(0);
    r.map_err(|_| anyhow!("无法写入系统凭据，未保存密钥"))
}
pub fn forget(name: &str) -> Result<()> {
    if credential(name).is_some() {
        unsafe { CredDeleteW(&HSTRING::from(name), CRED_TYPE_GENERIC, None) }
            .map_err(|_| anyhow!("系统凭据删除失败"))?
    }
    Ok(())
}
pub fn startup(enable: bool) -> Result<()> {
    let (run, _) = RegKey::predef(HKEY_CURRENT_USER)
        .create_subkey(r"Software\Microsoft\Windows\CurrentVersion\Run")?;
    if enable {
        run.set_value(
            "MobileSecurityBrief",
            &format!("\"{}\" --tray", std::env::current_exe()?.display()),
        )?
    } else if let Err(e) = run.delete_value("MobileSecurityBrief") {
        if e.kind() != std::io::ErrorKind::NotFound {
            return Err(e.into());
        }
    }
    Ok(())
}
pub fn open_link(raw: &str) -> Result<()> {
    let url = public_url(raw).ok_or_else(|| anyhow!("链接不符合 HTTPS 要求"))?;
    let r = unsafe {
        ShellExecuteW(
            None,
            &HSTRING::from("open"),
            &HSTRING::from(url),
            PCWSTR::null(),
            PCWSTR::null(),
            windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL,
        )
    };
    ensure!(r.0 as isize > 32, "未能打开系统浏览器");
    Ok(())
}
pub fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
        return;
    }
    let cfg = &app.config().app.windows[0];
    if let Err(err) = WebviewWindowBuilder::from_config(app, cfg).and_then(|b| b.build()) {
        eprintln!("主窗打开失败 {err}")
    }
}
pub fn tray(app: &AppHandle) -> Result<()> {
    let open = MenuItem::with_id(app, "open", "打开手机安全情报", true, None::<&str>)?;
    let update = MenuItem::with_id(app, "refresh", "立即检查", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "exit", "退出并停止采集", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &update, &quit])?;
    TrayIconBuilder::new()
        .tooltip("手机安全情报 · 双击查看")
        .icon(app.default_window_icon().unwrap().clone())
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "open" => show(app),
            "exit" => app.exit(0),
            "refresh" => {
                let _ = crate::request_refresh(&app.state::<crate::Shared>(), "");
            }
            _ => {}
        })
        .on_tray_icon_event(|icon, e| {
            if matches!(
                e,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
            ) {
                show(icon.app_handle())
            }
        })
        .build(app)?;
    Ok(())
}
fn escaped(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
pub fn notify(app: &AppHandle, title: &str, body: &str) -> Result<()> {
    let doc = XmlDocument::new()?;
    doc.LoadXml(&HSTRING::from(format!("<toast><visual><binding template=\"ToastGeneric\"><text>{}</text><text>{}</text></binding></visual></toast>",escaped(title),escaped(body))))?;
    let toast = ToastNotification::CreateToastNotification(&doc)?;
    let a = app.clone();
    toast.Activated(&TypedEventHandler::<ToastNotification, IInspectable>::new(
        move |_, _| {
            let b = a.clone();
            let _ = a.run_on_main_thread(move || show(&b));
            Ok(())
        },
    ))?;
    let notifier = ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(
        &app.config().identifier,
    ))?;
    // On a fresh LTSC install the per-app settings row may not exist
    // until Windows accepts the first Show. Respect any explicit denial.
    match notifier.Setting() {
        Ok(setting) => ensure!(
            setting == NotificationSetting::Enabled,
            "Windows 已禁用通知"
        ),
        Err(e) if e.code().0 as u32 == 0x80070490 => {}
        Err(e) => return Err(e.into()),
    }
    notifier.Show(&toast)?;
    // Keep the activation delegate alive after the originating window closes.
    static ACTIVE: std::sync::Mutex<std::collections::VecDeque<ToastNotification>> =
        std::sync::Mutex::new(std::collections::VecDeque::new());
    let mut active = ACTIVE.lock().unwrap();
    if active.len() >= 8 {
        active.pop_front();
    }
    active.push_back(toast);
    Ok(())
}
#[test]
fn credential_roundtrip() {
    let name = format!(
        "MobileSecurityBrief/Test-{}-{}",
        std::process::id(),
        crate::model::now()
    );
    assert!(credential(&name).is_none());
    save_credential(&name, "test-value-not-a-token").unwrap();
    let result = credential(&name);
    forget(&name).unwrap();
    assert_eq!(result.as_deref(), Some("test-value-not-a-token"));
    assert!(credential(&name).is_none());
}
