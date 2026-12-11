//! The notification-area icon: shown only while the window is hidden
//! to the tray. Left click restores; the menu offers Show AetherVault,
//! Lock Vault and Quit.
//!
//! Hand-rolled Win32, deliberately: a tray owned end to end —
//! own thread,
//! own hidden window, own popup menu, own message pump — is the
//! proven fix. Nothing here depends on a third-party event chain.
//!
//! Actions reach the app through `TrayEvents` atomic flags plus the
//! wake callback (the app drains them in `App::logic`, which eframe
//! runs while hidden). Show additionally re-shows the app window
//! directly from the tray thread, so restore works even if the egui
//! logic is asleep. Every tray event is logged (events only, never
//! secrets), so a dead tray is visible in the log instead of silent.

use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(not(windows))]
use std::sync::Arc;

/// What the tray asked for since the last frame.
#[derive(Default)]
pub struct TrayEvents {
    pub show: AtomicBool,
    pub lock: AtomicBool,
    pub quit: AtomicBool,
}

impl TrayEvents {
    pub fn take(flag: &AtomicBool) -> bool {
        flag.swap(false, Ordering::SeqCst)
    }
}

#[cfg(windows)]
mod win {
    use std::cell::Cell;
    use std::ffi::c_void;
    use std::ptr::null_mut;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{GetLastError, HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{
        CreateBitmap, CreateDIBSection, DeleteObject, BITMAPINFO, BI_RGB, DIB_RGB_COLORS, HGDIOBJ,
    };
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIM_ADD, NIM_DELETE,
        NIM_SETVERSION, NIN_SELECT, NOTIFYICONDATAW, NOTIFYICON_VERSION_4,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
        DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, FindWindowW, GetCursorPos,
        GetMessageW, LoadIconW, PostMessageW, PostQuitMessage, RegisterClassW,
        RegisterWindowMessageW, SendMessageTimeoutW, SetForegroundWindow, SetMenuDefaultItem,
        ShowWindow, TrackPopupMenu, TranslateMessage, HICON, ICONINFO, IDI_APPLICATION,
        MF_SEPARATOR, MF_STRING, MSG, SMTO_ABORTIFHUNG, SW_RESTORE, SW_SHOW, TPM_RETURNCMD,
        TPM_RIGHTBUTTON, WM_APP, WM_CONTEXTMENU, WM_DESTROY, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP,
        WNDCLASSW, WS_EX_TOOLWINDOW, WS_POPUP,
    };

    use super::TrayEvents;

    /// Shell callback: clicks on the icon arrive here.
    const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
    /// UI thread → tray thread: add the icon (sent, result returned).
    const WM_TRAY_SHOW: u32 = WM_APP + 2;
    /// UI thread → tray thread: remove the icon (posted).
    const WM_TRAY_HIDE: u32 = WM_APP + 3;
    /// UI thread → tray thread: remove the icon and exit (posted).
    const WM_TRAY_QUIT: u32 = WM_APP + 4;

    /// Keyboard Enter/Space on the icon (NOTIFYICON_VERSION_4).
    /// windows-sys names NIN_SELECT but not its +1 sibling.
    const NIN_KEYSELECT: u32 = NIN_SELECT + 1;

    const MENU_SHOW: usize = 1;
    const MENU_LOCK: usize = 2;
    const MENU_QUIT: usize = 3;

    const ICON_ID: u32 = 1;
    const ICON_SIZE: u32 = 32;

    /// NUL-terminated UTF-16. Always at least one element (the NUL),
    /// so the pointer is never an empty Vec's dangling address —
    /// passing that to a Win32 text API is a known crash class.
    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    /// Shared between the UI thread (`Tray`) and the tray thread.
    pub struct Shared {
        /// The tray thread's hidden window, 0 until it is up.
        hwnd: AtomicUsize,
        /// The tray thread failed to start; `show` must fail fast so
        /// the app falls back to minimising instead of hiding into
        /// nothing.
        failed: AtomicBool,
    }

    /// Tray-thread-only state. Reached from the window procedure via
    /// a thread-local; every field is a `Cell` because the procedure
    /// re-enters while the popup menu's modal loop runs.
    struct State {
        events: Arc<TrayEvents>,
        wake: Arc<dyn Fn() + Send + Sync>,
        /// Registered "TaskbarCreated" message (Explorer restart).
        taskbar_created: Cell<u32>,
        icon: Cell<HICON>,
        /// False for the shared system fallback icon, which must not
        /// be destroyed.
        icon_owned: Cell<bool>,
        icon_added: Cell<bool>,
    }

    thread_local! {
        static STATE: std::cell::RefCell<Option<Rc<State>>> =
            const { std::cell::RefCell::new(None) };
    }

    fn state() -> Option<Rc<State>> {
        STATE.with(|s| s.borrow().clone())
    }

    // GetModuleHandleW lives behind the Win32_System_LibraryLoader
    // windows-sys feature, which this crate does not enable; declare
    // the one kernel32 entry point directly instead of widening the
    // dependency for it.
    extern "system" {
        fn GetModuleHandleW(lp_module_name: *const u16) -> *mut c_void;
    }

    pub struct Tray {
        events: Arc<TrayEvents>,
        shared: Arc<Shared>,
    }

    impl Tray {
        /// `wake` repaints the app (it runs `App::logic` even while
        /// hidden). The tray thread starts now; the icon itself is
        /// only added by `show`, i.e. while the window is hidden.
        pub fn new(events: Arc<TrayEvents>, wake: impl Fn() + Send + Sync + 'static) -> Self {
            let shared = Arc::new(Shared {
                hwnd: AtomicUsize::new(0),
                failed: AtomicBool::new(false),
            });
            let thread_shared = shared.clone();
            let thread_events = events.clone();
            let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(wake);
            let spawned = std::thread::Builder::new()
                .name("aethervault-tray".to_string())
                .spawn(move || tray_thread(thread_shared, thread_events, wake));
            if let Err(e) = spawned {
                crate::log::line(&format!("tray: thread failed to start: {e}"));
                shared.failed.store(true, Ordering::SeqCst);
            }
            Self { events, shared }
        }

        pub fn events(&self) -> &Arc<TrayEvents> {
            &self.events
        }

        /// Show the icon. Synchronous: the tray thread adds the icon
        /// and answers, so a failure here still lets the caller fall
        /// back to minimising instead of hiding into nothing.
        pub fn show(&mut self) -> Result<(), String> {
            // The thread normally came up long before the first hide;
            // wait briefly in case it has not.
            let mut hwnd = self.shared.hwnd.load(Ordering::SeqCst);
            for _ in 0..200 {
                if hwnd != 0 || self.shared.failed.load(Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
                hwnd = self.shared.hwnd.load(Ordering::SeqCst);
            }
            if hwnd == 0 {
                let msg = "tray thread is not running".to_string();
                crate::log::line(&format!("tray: show failed: {msg}"));
                return Err(msg);
            }
            let mut result: usize = 0;
            // SAFETY: hwnd is the tray thread's window; the timeout
            // keeps a hung tray thread from blocking the UI forever.
            let sent = unsafe {
                SendMessageTimeoutW(
                    hwnd as HWND,
                    WM_TRAY_SHOW,
                    0,
                    0,
                    SMTO_ABORTIFHUNG,
                    2000,
                    &mut result,
                )
            };
            if sent == 0 {
                let msg = format!("tray thread did not answer (error {})", unsafe {
                    GetLastError()
                });
                crate::log::line(&format!("tray: show failed: {msg}"));
                return Err(msg);
            }
            if result == 0 {
                return Err("tray icon could not be added".to_string());
            }
            Ok(())
        }

        pub fn hide(&mut self) {
            let hwnd = self.shared.hwnd.load(Ordering::SeqCst);
            if hwnd != 0 {
                // SAFETY: posted to our own tray window; no payload.
                unsafe { PostMessageW(hwnd as HWND, WM_TRAY_HIDE, 0, 0) };
            }
        }
    }

    impl Drop for Tray {
        fn drop(&mut self) {
            let hwnd = self.shared.hwnd.load(Ordering::SeqCst);
            if hwnd != 0 {
                // SAFETY: posted to our own tray window; no payload.
                // The thread removes the icon, destroys its window
                // and exits. If the process ends first, Explorer
                // drops the icon of a dead process on its own.
                unsafe { PostMessageW(hwnd as HWND, WM_TRAY_QUIT, 0, 0) };
            }
        }
    }

    fn tray_thread(
        shared: Arc<Shared>,
        events: Arc<TrayEvents>,
        wake: Arc<dyn Fn() + Send + Sync>,
    ) {
        // SAFETY: null name = this process's executable module.
        let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
        let class_name = wide("AetherVaultTrayWindow");
        // SAFETY: zeroed WNDCLASSW with the fields below set; the
        // class name outlives the registration call.
        let atom = unsafe {
            let mut class: WNDCLASSW = std::mem::zeroed();
            class.lpfnWndProc = Some(wnd_proc);
            class.hInstance = instance;
            class.lpszClassName = class_name.as_ptr();
            RegisterClassW(&class)
        };
        if atom == 0 {
            // ERROR_CLASS_ALREADY_EXISTS would be harmless; anything
            // else surfaces as a failed CreateWindowExW below.
            crate::log::line(&format!(
                "tray: RegisterClassW returned 0 (error {})",
                unsafe { GetLastError() }
            ));
        }
        // A hidden top-level window, not message-only: message-only
        // windows never receive the TaskbarCreated broadcast, and a
        // real (never shown) window is the owner TrackPopupMenu
        // needs for correct dismissal. WS_EX_TOOLWINDOW keeps it
        // out of the taskbar and Alt-Tab. The title deliberately
        // differs from the app window's, which is found by title.
        let title = wide("AetherVault Tray");
        // SAFETY: registered class, NUL-terminated strings, no parent.
        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_TOOLWINDOW,
                class_name.as_ptr(),
                title.as_ptr(),
                WS_POPUP,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                instance,
                std::ptr::null(),
            )
        };
        if hwnd.is_null() {
            crate::log::line(&format!(
                "tray: CreateWindowExW failed (error {})",
                unsafe { GetLastError() }
            ));
            shared.failed.store(true, Ordering::SeqCst);
            return;
        }

        // Explorer restart: the shell broadcasts this registered
        // message and every tray icon must be re-added.
        let taskbar_name = wide("TaskbarCreated");
        // SAFETY: NUL-terminated registered-message name.
        let taskbar_created = unsafe { RegisterWindowMessageW(taskbar_name.as_ptr()) };
        if taskbar_created == 0 {
            crate::log::line(
                "tray: TaskbarCreated registration failed; Explorer restart will drop the icon",
            );
        }

        STATE.with(|s| {
            *s.borrow_mut() = Some(Rc::new(State {
                events,
                wake,
                taskbar_created: Cell::new(taskbar_created),
                icon: Cell::new(null_mut()),
                icon_owned: Cell::new(false),
                icon_added: Cell::new(false),
            }));
        });
        shared.hwnd.store(hwnd as usize, Ordering::SeqCst);
        crate::log::line("tray: thread up");

        // SAFETY: plain message pump for this thread's window.
        unsafe {
            let mut msg: MSG = std::mem::zeroed();
            loop {
                let got = GetMessageW(&mut msg, null_mut(), 0, 0);
                if got <= 0 {
                    // 0 = WM_QUIT, -1 = error; either way we are done.
                    if got < 0 {
                        crate::log::line(&format!(
                            "tray: GetMessageW failed (error {})",
                            GetLastError()
                        ));
                    }
                    break;
                }
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        shared.hwnd.store(0, Ordering::SeqCst);
        STATE.with(|s| *s.borrow_mut() = None);
        crate::log::line("tray: thread exited");
    }

    // Safe fn: coerces to the unsafe WNDPROC pointer type, and the
    // unsafe blocks inside stay meaningful (edition 2021).
    extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        let Some(state) = state() else {
            // SAFETY: default handling for our own window.
            return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
        };
        match msg {
            WM_TRAY_CALLBACK => {
                // NOTIFYICON_VERSION_4: the event is the low word of
                // lParam (the high word carries the icon id).
                match (lparam as u32) & 0xFFFF {
                    WM_LBUTTONUP | NIN_SELECT | NIN_KEYSELECT => {
                        crate::log::line("tray: left click");
                        do_show(&state);
                    }
                    WM_RBUTTONUP | WM_CONTEXTMENU => show_menu(&state, hwnd),
                    _ => {}
                }
                0
            }
            WM_TRAY_SHOW => {
                if add_icon(&state, hwnd) {
                    1
                } else {
                    0
                }
            }
            WM_TRAY_HIDE => {
                remove_icon(&state, hwnd);
                0
            }
            WM_TRAY_QUIT => {
                remove_icon(&state, hwnd);
                let icon = state.icon.get();
                if state.icon_owned.get() && !icon.is_null() {
                    // SAFETY: icon we created and still own.
                    unsafe { DestroyIcon(icon) };
                    state.icon.set(null_mut());
                    state.icon_owned.set(false);
                }
                // SAFETY: our own window, on its own thread; sends
                // WM_DESTROY, which posts the quit message.
                unsafe { DestroyWindow(hwnd) };
                0
            }
            WM_DESTROY => {
                // SAFETY: ends this thread's message pump.
                unsafe { PostQuitMessage(0) };
                0
            }
            _ if msg != 0 && msg == state.taskbar_created.get() => {
                crate::log::line("tray: Explorer restarted (TaskbarCreated)");
                if state.icon_added.get() {
                    // The shell forgot the icon; add it again.
                    state.icon_added.set(false);
                    add_icon(&state, hwnd);
                }
                0
            }
            // SAFETY: default handling for our own window.
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    fn notify_data(state: &State, hwnd: HWND) -> NOTIFYICONDATAW {
        // SAFETY: zeroed NOTIFYICONDATAW with the fields below set.
        let mut data: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        data.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        data.hWnd = hwnd;
        data.uID = ICON_ID;
        data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        data.uCallbackMessage = WM_TRAY_CALLBACK;
        data.hIcon = state.icon.get();
        let tip = wide("AetherVault — click to restore");
        let n = tip.len().min(data.szTip.len());
        data.szTip[..n].copy_from_slice(&tip[..n]);
        data.Anonymous.uVersion = NOTIFYICON_VERSION_4;
        data
    }

    fn add_icon(state: &State, hwnd: HWND) -> bool {
        if state.icon_added.get() {
            return true;
        }
        if state.icon.get().is_null() {
            match create_icon() {
                Some((icon, owned)) => {
                    state.icon.set(icon);
                    state.icon_owned.set(owned);
                }
                None => {
                    crate::log::line("tray: no icon could be created");
                    return false;
                }
            }
        }
        let data = notify_data(state, hwnd);
        // SAFETY: data is fully initialised for NIM_ADD.
        if unsafe { Shell_NotifyIconW(NIM_ADD, &data) } == 0 {
            crate::log::line(&format!("tray: NIM_ADD failed (error {})", unsafe {
                GetLastError()
            }));
            return false;
        }
        // SAFETY: same data; uVersion selects the v4 callback format.
        if unsafe { Shell_NotifyIconW(NIM_SETVERSION, &data) } == 0 {
            // Not fatal: the icon is up, callbacks just use the
            // legacy format, whose event also sits in lParam's low
            // word for the messages handled above.
            crate::log::line("tray: NIM_SETVERSION failed; legacy callbacks");
        }
        state.icon_added.set(true);
        crate::log::line("tray: icon shown");
        true
    }

    fn remove_icon(state: &State, hwnd: HWND) {
        if !state.icon_added.get() {
            return;
        }
        let data = notify_data(state, hwnd);
        // SAFETY: cbSize/hWnd/uID identify the icon to remove.
        if unsafe { Shell_NotifyIconW(NIM_DELETE, &data) } == 0 {
            crate::log::line(&format!("tray: NIM_DELETE failed (error {})", unsafe {
                GetLastError()
            }));
        } else {
            crate::log::line("tray: icon hidden");
        }
        state.icon_added.set(false);
    }

    /// Show: flag + wake for the app, and re-show the window right
    /// here so restore does not depend on egui logic waking up.
    /// The app's own restore (icon removal, focus) follows when it
    /// drains the flag; showing an already-shown window is a no-op.
    fn do_show(state: &State) {
        state.events.show.store(true, Ordering::SeqCst);
        (state.wake)();
        show_app_window();
    }

    fn show_app_window() {
        let title = wide(crate::ui::WINDOW_TITLE);
        // SAFETY: NUL-terminated title; same lookup the
        // single-instance poke uses (platform::instance).
        unsafe {
            let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
            if hwnd.is_null() {
                crate::log::line("tray: app window not found by title");
                return;
            }
            ShowWindow(hwnd, SW_SHOW);
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
    }

    fn show_menu(state: &State, hwnd: HWND) {
        // SAFETY: menu built, tracked and destroyed on this thread;
        // every string is NUL-terminated and outlives its call.
        unsafe {
            let menu = CreatePopupMenu();
            if menu.is_null() {
                crate::log::line(&format!(
                    "tray: CreatePopupMenu failed (error {})",
                    GetLastError()
                ));
                return;
            }
            let show = wide("Show AetherVault");
            let lock = wide("Lock Vault");
            let quit = wide("Quit");
            AppendMenuW(menu, MF_STRING, MENU_SHOW, show.as_ptr());
            AppendMenuW(menu, MF_STRING, MENU_LOCK, lock.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
            AppendMenuW(menu, MF_STRING, MENU_QUIT, quit.as_ptr());
            SetMenuDefaultItem(menu, MENU_SHOW as u32, 0);

            let mut cursor = POINT { x: 0, y: 0 };
            GetCursorPos(&mut cursor);
            // The classic tray-menu recipe: foreground our window
            // first so the menu dismisses on an outside click, and
            // post WM_NULL afterwards so it closes cleanly.
            SetForegroundWindow(hwnd);
            let cmd = TrackPopupMenu(
                menu,
                TPM_RETURNCMD | TPM_RIGHTBUTTON,
                cursor.x,
                cursor.y,
                0,
                hwnd,
                std::ptr::null(),
            );
            PostMessageW(hwnd, WM_NULL, 0, 0);
            DestroyMenu(menu);

            match cmd as usize {
                MENU_SHOW => {
                    crate::log::line("tray: menu Show");
                    do_show(state);
                }
                MENU_LOCK => {
                    crate::log::line("tray: menu Lock");
                    state.events.lock.store(true, Ordering::SeqCst);
                    (state.wake)();
                }
                MENU_QUIT => {
                    crate::log::line("tray: menu Quit");
                    state.events.quit.store(true, Ordering::SeqCst);
                    (state.wake)();
                }
                _ => crate::log::line("tray: menu dismissed"),
            }
        }
    }

    /// The bundled icon as an HICON, or the shared system icon as a
    /// fallback. The bool says whether we own (must destroy) it.
    fn create_icon() -> Option<(HICON, bool)> {
        let (rgba, size, _) = super::super::icon_rgba();
        let small = super::super::downscale(&rgba, size, ICON_SIZE);
        let expected = (ICON_SIZE * ICON_SIZE * 4) as usize;
        if small.len() == expected && small.iter().skip(3).step_by(4).any(|a| *a != 0) {
            // RGBA → BGRA, the DIB byte order.
            let mut bgra = Vec::with_capacity(expected);
            for px in small.as_chunks::<4>().0 {
                bgra.extend_from_slice(&[px[2], px[1], px[0], px[3]]);
            }
            if let Some(icon) = icon_from_bgra(&bgra) {
                return Some((icon, true));
            }
            crate::log::line("tray: CreateIconIndirect path failed; system icon fallback");
        } else {
            crate::log::line("tray: bundled icon unusable; system icon fallback");
        }
        // SAFETY: shared system icon; never destroyed by us.
        let icon = unsafe { LoadIconW(null_mut(), IDI_APPLICATION) };
        if icon.is_null() {
            None
        } else {
            Some((icon, false))
        }
    }

    fn icon_from_bgra(bgra: &[u8]) -> Option<HICON> {
        // SAFETY: DIB section filled from bgra (exactly ICON_SIZE²
        // pixels), all-zero 1bpp mask (alpha comes from the colour
        // bitmap), bitmaps deleted once the icon has copied them.
        unsafe {
            let mut info: BITMAPINFO = std::mem::zeroed();
            info.bmiHeader.biSize =
                std::mem::size_of::<windows_sys::Win32::Graphics::Gdi::BITMAPINFOHEADER>() as u32;
            info.bmiHeader.biWidth = ICON_SIZE as i32;
            info.bmiHeader.biHeight = -(ICON_SIZE as i32); // top-down
            info.bmiHeader.biPlanes = 1;
            info.bmiHeader.biBitCount = 32;
            info.bmiHeader.biCompression = BI_RGB;
            let mut bits: *mut c_void = null_mut();
            let color =
                CreateDIBSection(null_mut(), &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
            if color.is_null() || bits.is_null() {
                if !color.is_null() {
                    DeleteObject(color as HGDIOBJ);
                }
                return None;
            }
            std::ptr::copy_nonoverlapping(bgra.as_ptr(), bits as *mut u8, bgra.len());
            // 32×32 at 1bpp = 4 bytes per row.
            let mask_bits = [0u8; (ICON_SIZE * ICON_SIZE / 8) as usize];
            let mask = CreateBitmap(
                ICON_SIZE as i32,
                ICON_SIZE as i32,
                1,
                1,
                mask_bits.as_ptr() as *const c_void,
            );
            if mask.is_null() {
                DeleteObject(color as HGDIOBJ);
                return None;
            }
            let icon_info = ICONINFO {
                fIcon: 1,
                xHotspot: 0,
                yHotspot: 0,
                hbmMask: mask,
                hbmColor: color,
            };
            let icon = CreateIconIndirect(&icon_info);
            DeleteObject(color as HGDIOBJ);
            DeleteObject(mask as HGDIOBJ);
            if icon.is_null() {
                None
            } else {
                Some(icon)
            }
        }
    }
}

#[cfg(windows)]
pub use win::Tray;

/// Elsewhere there is no tray: Hide to Tray minimises instead.
#[cfg(not(windows))]
pub struct Tray {
    events: Arc<TrayEvents>,
}

#[cfg(not(windows))]
impl Tray {
    pub fn new(events: Arc<TrayEvents>, _wake: impl Fn() + Send + Sync + 'static) -> Self {
        Self { events }
    }

    pub fn events(&self) -> &Arc<TrayEvents> {
        &self.events
    }

    pub fn show(&mut self) -> Result<(), String> {
        Err("unsupported".to_string())
    }

    pub fn hide(&mut self) {}
}
