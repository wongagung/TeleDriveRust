use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use eframe::egui;
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem};
use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

pub fn extract_win32_hwnd(cc: &eframe::CreationContext<'_>) -> isize {
    #[cfg(target_os = "windows")]
    {
        use raw_window_handle::{HasWindowHandle, RawWindowHandle};
        if let Ok(handle) = cc.window_handle()
            && let RawWindowHandle::Win32(win32) = handle.as_raw()
        {
            return win32.hwnd.get();
        }
    }
    let _ = cc;
    0
}

pub fn restore_native_window(hwnd: isize, ctx: &egui::Context) {
    #[cfg(target_os = "windows")]
    if hwnd != 0 {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SW_RESTORE, SW_SHOW, SetForegroundWindow, ShowWindow,
        };
        unsafe {
            let h = hwnd as *mut std::ffi::c_void;
            ShowWindow(h, SW_SHOW);
            ShowWindow(h, SW_RESTORE);
            SetForegroundWindow(h);
        }
    }
    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    ctx.request_repaint();
}

pub fn close_native_window(hwnd: isize, ctx: &egui::Context) {
    #[cfg(target_os = "windows")]
    if hwnd != 0 {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            PostMessageW, SW_SHOW, ShowWindow, WM_CLOSE,
        };
        unsafe {
            let h = hwnd as *mut std::ffi::c_void;
            ShowWindow(h, SW_SHOW);
            PostMessageW(h, WM_CLOSE, 0, 0);
        }
    }
    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    ctx.request_repaint();
}

pub fn setup_system_tray(
    ctx: egui::Context,
    allow_exit: Arc<AtomicBool>,
    hwnd: isize,
) -> Option<TrayIcon> {
    let menu = Menu::new();
    let open_item = MenuItem::with_id(MenuId::new("open"), "Open GramDrive", true, None);
    let quit_item = MenuItem::with_id(MenuId::new("quit"), "Quit (Unmount && Exit)", true, None);
    let _ = menu.append(&open_item);
    let _ = menu.append(&quit_item);

    let img = image::load_from_memory(include_bytes!("../../../assets/icon.png"))
        .ok()?
        .into_rgba8();
    let (w, h) = img.dimensions();
    let icon = tray_icon::Icon::from_rgba(img.into_raw(), w, h).ok()?;

    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("GramDrive — Running in background")
        .with_icon(icon)
        .build()
        .ok()?;

    let open_id = open_item.id().clone();
    let quit_id = quit_item.id().clone();

    std::thread::spawn(move || {
        let menu_rx = MenuEvent::receiver();
        let tray_rx = TrayIconEvent::receiver();
        loop {
            if let Ok(ev) = menu_rx.try_recv() {
                if ev.id == open_id {
                    restore_native_window(hwnd, &ctx);
                } else if ev.id == quit_id {
                    allow_exit.store(true, Ordering::SeqCst);
                    close_native_window(hwnd, &ctx);
                    break;
                }
            }
            if let Ok(ev) = tray_rx.try_recv()
                && matches!(
                    ev,
                    TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } | TrayIconEvent::DoubleClick {
                        button: MouseButton::Left,
                        ..
                    }
                )
            {
                restore_native_window(hwnd, &ctx);
            }
            std::thread::sleep(std::time::Duration::from_millis(60));
        }
    });

    Some(tray)
}
