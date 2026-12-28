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

/// The tray window's class and title, suffixed with the
/// vault-folder hash. The single-instance poke
/// (platform::instance) finds the running app by THESE —
/// never by the bare app title, which any other window could
/// also carry. The hash matters with two portable copies
/// running: a second launch of copy B must poke copy B's
/// tray, not whichever copy's identically-named tray window
/// FindWindowW happens to return first.
#[cfg(any(windows, test))]
fn tray_names(folder_hash: u64) -> (String, String) {
    (
        format!("AetherVaultTrayWindow-{folder_hash:016x}"),
        format!("AetherVault Tray {folder_hash:016x}"),
    )
}

#[cfg(windows)]
pub(crate) fn tray_class() -> String {
    tray_names(super::instance::folder_hash()).0
}

#[cfg(windows)]
pub(crate) fn tray_title() -> String {
    tray_names(super::instance::folder_hash()).1
}
/// Second instance → tray thread: show the app window
/// (WM_APP + 5; the tray's own messages live in `win`).
#[cfg(windows)]
pub(crate) const WM_TRAY_POKE: u32 = 0x8000 + 5;

/// Whether an internal tray message (show/hide/quit the
/// icon, quit the tray thread) is really from this process.
/// Those messages are plain WM_APP+n to a window any
/// same-desktop process can find by class/title, so without
/// a check another process could post WM_APP+4 and kill
/// the tray thread — stranding a hidden window with no
/// icon — or hide/show the icon at will. The UI thread
/// carries a per-process random token in wParam; only an
/// exact match is honoured. The shell callback and the
/// second-instance poke cannot carry the token (Explorer /
/// another process sends them) and stay unauthenticated:
/// they can only show the window or open the menu, which a
/// same-session process could do directly anyway, and the
/// menu's Lock/Quit still need the user's own click.
#[cfg(any(windows, test))]
fn internal_msg_authorized(wparam: usize, token: usize) -> bool {
    token != 0 && wparam == token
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
        NIM_MODIFY, NIM_SETVERSION, NIN_SELECT, NOTIFYICONDATAW, NOTIFYICON_VERSION_4,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
        DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, EnumWindows, GetCursorPos,
        GetMessageW, GetWindowTextW, GetWindowThreadProcessId, IsIconic, KillTimer, LoadIconW,
        LoadImageW, PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW,
        SendMessageTimeoutW, SetForegroundWindow, SetMenuDefaultItem, SetTimer, ShowWindow,
        TrackPopupMenu, TranslateMessage, HICON, ICONINFO, IDI_APPLICATION, IMAGE_ICON,
        LR_DEFAULTCOLOR, MF_SEPARATOR, MF_STRING, MSG, SMTO_ABORTIFHUNG, SW_RESTORE, SW_SHOW,
        TPM_RETURNCMD, TPM_RIGHTBUTTON, WM_APP, WM_CONTEXTMENU, WM_DESTROY, WM_LBUTTONUP, WM_NULL,
        WM_RBUTTONUP, WM_TIMER, WNDCLASSW, WS_EX_TOOLWINDOW, WS_POPUP,
    };

    use super::TrayEvents;

    /// Shell callback: clicks on the icon arrive here.
    const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
    /// UI thread → tray thread: add the icon (sent, result
    /// returned). wParam carries the internal-message token
    /// (see `super::internal_msg_authorized`).
    const WM_TRAY_SHOW: u32 = WM_APP + 2;
    /// UI thread → tray thread: remove the icon. Token in wParam.
    const WM_TRAY_HIDE: u32 = WM_APP + 3;
    /// UI thread → tray thread: remove the icon and exit.
    /// Token in wParam.
    const WM_TRAY_QUIT: u32 = WM_APP + 4;
    /// Second instance → tray thread: show the app window.
    const WM_TRAY_POKE: u32 = super::WM_TRAY_POKE;
    /// Reconcile retry timer (desired vs actual icon state).
    const TIMER_RECONCILE: usize = 1;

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
        /// Desired icon visibility, set by the UI thread before
        /// it asks. The tray thread reconciles the shell state
        /// towards this (including on a retry timer), so a
        /// failed NIM_ADD/NIM_DELETE or an Explorer restart
        /// cannot leave the icon desynced from the window.
        desired_visible: AtomicBool,
        /// Per-process random token the UI thread puts in
        /// wParam of internal show/hide/quit messages; the
        /// tray thread ignores those messages without it.
        token: usize,
    }

    /// Tray-thread-only state. Reached from the window procedure via
    /// a thread-local; every field is a `Cell` because the procedure
    /// re-enters while the popup menu's modal loop runs.
    struct State {
        events: Arc<TrayEvents>,
        wake: Arc<dyn Fn() + Send + Sync>,
        shared: Arc<Shared>,
        /// Registered "TaskbarCreated" message (Explorer restart).
        taskbar_created: Cell<u32>,
        icon: Cell<HICON>,
        /// False for the shared system fallback icon, which must not
        /// be destroyed.
        icon_owned: Cell<bool>,
        icon_added: Cell<bool>,
        /// NIM_SETVERSION(NOTIFYICON_VERSION_4) succeeded for the
        /// current icon. Under VERSION_4 the shell sends
        /// WM_CONTEXTMENU / NIN_SELECT; in legacy mode it sends
        /// WM_RBUTTONUP / WM_LBUTTONUP. Handling both pairs
        /// unconditionally double-fires (two menus / show+menu)
        /// whenever the shell sends both, so exactly one pair
        /// is honoured, chosen by this flag.
        version4: Cell<bool>,
        /// A popup menu is tracking; re-entrant callbacks during
        /// its modal loop must not stack a second menu.
        menu_open: Cell<bool>,
        /// Reconcile-timer attempts since the last success.
        reconcile_attempts: Cell<u32>,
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
                desired_visible: AtomicBool::new(false),
                // Never zero: zero is what an unauthenticated
                // sender posts by default.
                token: (u64::from_le_bytes(crate::crypto::random_bytes::<8>()) | 1) as usize,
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
            self.shared.desired_visible.store(true, Ordering::SeqCst);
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
                self.shared.desired_visible.store(false, Ordering::SeqCst);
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
                    self.shared.token,
                    0,
                    SMTO_ABORTIFHUNG,
                    2000,
                    &mut result,
                )
            };
            if sent == 0 || result == 0 {
                // The caller falls back to minimising, so the
                // icon must not appear later via the reconcile
                // timer: drop the desired state and clean up
                // any partial add.
                self.shared.desired_visible.store(false, Ordering::SeqCst);
                // SAFETY: posted to our own tray window; token in wParam.
                unsafe { PostMessageW(hwnd as HWND, WM_TRAY_HIDE, self.shared.token, 0) };
                let msg = if sent == 0 {
                    format!("tray thread did not answer (error {})", unsafe {
                        GetLastError()
                    })
                } else {
                    "tray icon could not be added".to_string()
                };
                crate::log::line(&format!("tray: show failed: {msg}"));
                return Err(msg);
            }
            Ok(())
        }

        pub fn hide(&mut self) {
            self.shared.desired_visible.store(false, Ordering::SeqCst);
            let hwnd = self.shared.hwnd.load(Ordering::SeqCst);
            if hwnd == 0 {
                return;
            }
            // Synchronous, like show: a posted hide could be
            // overtaken by a sent show (sent messages are
            // processed before queued posted ones), leaving the
            // window hidden with no icon. The timeout keeps a
            // hung tray thread from blocking the UI; the desired
            // state + reconcile timer still converge the icon.
            let mut result: usize = 0;
            // SAFETY: hwnd is the tray thread's window.
            let sent = unsafe {
                SendMessageTimeoutW(
                    hwnd as HWND,
                    WM_TRAY_HIDE,
                    self.shared.token,
                    0,
                    SMTO_ABORTIFHUNG,
                    2000,
                    &mut result,
                )
            };
            if sent == 0 {
                crate::log::line(&format!(
                    "tray: hide not answered (error {}); reconcile will retry",
                    unsafe { GetLastError() }
                ));
            }
        }
    }

    impl Drop for Tray {
        fn drop(&mut self) {
            self.shared.desired_visible.store(false, Ordering::SeqCst);
            let hwnd = self.shared.hwnd.load(Ordering::SeqCst);
            if hwnd != 0 {
                // SAFETY: posted to our own tray window; token in wParam.
                // The thread removes the icon, destroys its window
                // and exits. If the process ends first, Explorer
                // drops the icon of a dead process on its own.
                unsafe { PostMessageW(hwnd as HWND, WM_TRAY_QUIT, self.shared.token, 0) };
            }
        }
    }

    fn tray_thread(
        shared: Arc<Shared>,
        events: Arc<TrayEvents>,
        wake: Arc<dyn Fn() + Send + Sync>,
    ) {
        // Any exit — pump end, early failure, or a panic in the
        // window procedure — marks the tray failed, so `show`
        // fails fast and the app minimises instead of hiding
        // into a tray that is no longer there.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            tray_thread_inner(&shared, events, wake)
        }));
        if result.is_err() {
            crate::log::line("tray: thread panicked");
        }
        shared.hwnd.store(0, Ordering::SeqCst);
        shared.failed.store(true, Ordering::SeqCst);
        crate::log::line("tray: thread exited");
    }

    fn tray_thread_inner(
        shared: &Arc<Shared>,
        events: Arc<TrayEvents>,
        wake: Arc<dyn Fn() + Send + Sync>,
    ) {
        // SAFETY: null name = this process's executable module.
        let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
        let class_name = wide(&super::tray_class());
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
        let title = wide(&super::tray_title());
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
                shared: shared.clone(),
                taskbar_created: Cell::new(taskbar_created),
                icon: Cell::new(null_mut()),
                icon_owned: Cell::new(false),
                icon_added: Cell::new(false),
                version4: Cell::new(false),
                menu_open: Cell::new(false),
                reconcile_attempts: Cell::new(0),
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
        STATE.with(|s| *s.borrow_mut() = None);
    }

    // Safe fn: coerces to the unsafe WNDPROC pointer type, and the
    // unsafe blocks inside stay meaningful (edition 2021).
    // A panic must never unwind across this FFI boundary into
    // the OS message dispatch (undefined behaviour, and in
    // practice a dead tray thread with the window hidden):
    // catch it here, log it, and answer as handled. The tray
    // thread's outer catch_unwind remains as a backstop.
    extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            wnd_proc_inner(hwnd, msg, wparam, lparam)
        })) {
            Ok(result) => result,
            Err(_) => {
                crate::log::line("tray: window procedure panicked; message dropped");
                0
            }
        }
    }

    fn wnd_proc_inner(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        let Some(state) = state() else {
            // SAFETY: default handling for our own window.
            return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
        };
        match msg {
            WM_TRAY_CALLBACK => {
                // The event is the low word of lParam (the high
                // word carries the icon id under VERSION_4).
                // Honour exactly one click pair: under VERSION_4
                // the shell sends WM_CONTEXTMENU / NIN_SELECT,
                // in legacy mode WM_RBUTTONUP / WM_LBUTTONUP.
                // Handling both pairs double-fires the menu
                // (and show) when the shell sends both.
                let version4 = state.version4.get();
                match (lparam as u32) & 0xFFFF {
                    WM_CONTEXTMENU if version4 => show_menu(&state, hwnd),
                    WM_RBUTTONUP if !version4 => show_menu(&state, hwnd),
                    NIN_SELECT | NIN_KEYSELECT if version4 => {
                        crate::log::line("tray: left click");
                        do_show(&state);
                    }
                    WM_LBUTTONUP if !version4 => {
                        crate::log::line("tray: left click");
                        do_show(&state);
                    }
                    _ => {}
                }
                0
            }
            WM_TRAY_POKE => {
                // A second launch found us by our unique class
                // and title and asks for the window back.
                crate::log::line("tray: poke from second instance");
                do_show(&state);
                0
            }
            WM_TIMER if wparam == TIMER_RECONCILE => {
                reconcile(&state, hwnd);
                0
            }
            // Internal messages without this process's token
            // are dropped silently (no log: a forged-message
            // flood must not become a log flood). Returning 0
            // for a forged SHOW also fails the sender's
            // result check exactly like a failed add.
            WM_TRAY_SHOW if !super::internal_msg_authorized(wparam, state.shared.token) => 0,
            WM_TRAY_HIDE if !super::internal_msg_authorized(wparam, state.shared.token) => 0,
            WM_TRAY_QUIT if !super::internal_msg_authorized(wparam, state.shared.token) => 0,
            WM_TRAY_SHOW => {
                state.shared.desired_visible.store(true, Ordering::SeqCst);
                state.reconcile_attempts.set(0);
                if add_icon(&state, hwnd) {
                    1
                } else {
                    0
                }
            }
            WM_TRAY_HIDE => {
                state.shared.desired_visible.store(false, Ordering::SeqCst);
                state.reconcile_attempts.set(0);
                if remove_icon(&state, hwnd) {
                    1
                } else {
                    0
                }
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
                // The shell forgot the icon (and its version).
                state.icon_added.set(false);
                state.version4.set(false);
                if state.shared.desired_visible.load(Ordering::SeqCst) {
                    state.reconcile_attempts.set(0);
                    // add_icon schedules reconcile retries itself
                    // if the shell is not ready yet.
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

    /// Drive the shell icon towards the desired state; called
    /// by the retry timer after any NIM_* failure.
    fn reconcile(state: &State, hwnd: HWND) {
        let desired = state.shared.desired_visible.load(Ordering::SeqCst);
        let done = if desired {
            state.icon_added.get() || add_icon(state, hwnd)
        } else {
            !state.icon_added.get() || remove_icon(state, hwnd)
        };
        if done {
            state.reconcile_attempts.set(0);
            // SAFETY: our own window and timer id.
            unsafe { KillTimer(hwnd, TIMER_RECONCILE) };
        }
        // On failure add_icon/remove_icon already scheduled the
        // next attempt (or gave up after the cap).
    }

    fn schedule_reconcile(state: &State, hwnd: HWND) {
        let attempts = state.reconcile_attempts.get() + 1;
        state.reconcile_attempts.set(attempts);
        if attempts > 10 {
            crate::log::line("tray: icon state could not be reconciled; giving up");
            // SAFETY: our own window and timer id.
            unsafe { KillTimer(hwnd, TIMER_RECONCILE) };
            return;
        }
        // SAFETY: our own window; WM_TIMER arrives in wnd_proc.
        unsafe { SetTimer(hwnd, TIMER_RECONCILE, 1000, None) };
    }

    fn add_icon(state: &State, hwnd: HWND) -> bool {
        // Retry TaskbarCreated registration if it failed at
        // startup: without it an Explorer restart drops the
        // icon for good.
        if state.taskbar_created.get() == 0 {
            let name = wide("TaskbarCreated");
            // SAFETY: NUL-terminated registered-message name.
            let msg = unsafe { RegisterWindowMessageW(name.as_ptr()) };
            if msg != 0 {
                state.taskbar_created.set(msg);
                crate::log::line("tray: TaskbarCreated registration recovered");
            }
        }
        if state.icon.get().is_null() {
            match create_icon() {
                Some((icon, owned)) => {
                    state.icon.set(icon);
                    state.icon_owned.set(owned);
                }
                None => {
                    crate::log::line("tray: no icon could be created");
                    schedule_reconcile(state, hwnd);
                    return false;
                }
            }
        }
        let data = notify_data(state, hwnd);
        if state.icon_added.get() {
            // Already up per our bookkeeping: refresh with
            // MODIFY, which also proves the shell still has it.
            // SAFETY: data is fully initialised.
            if unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) } != 0 {
                set_version(state, &data);
                return true;
            }
            crate::log::line("tray: NIM_MODIFY failed; re-adding icon");
            state.icon_added.set(false);
            state.version4.set(false);
        }
        // SAFETY: data is fully initialised for NIM_ADD.
        if unsafe { Shell_NotifyIconW(NIM_ADD, &data) } == 0 {
            let err = unsafe { GetLastError() };
            // Desync the other way: the shell may already hold
            // the icon (an earlier NIM_DELETE failed, or a
            // previous add actually landed). MODIFY adopts it.
            // SAFETY: data is fully initialised.
            if unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) } == 0 {
                crate::log::line(&format!(
                    "tray: NIM_ADD failed (error {err}) and NIM_MODIFY fallback failed"
                ));
                schedule_reconcile(state, hwnd);
                return false;
            }
            crate::log::line("tray: NIM_ADD failed but icon adopted via NIM_MODIFY");
        }
        state.icon_added.set(true);
        set_version(state, &data);
        state.reconcile_attempts.set(0);
        // SAFETY: our own window and timer id.
        unsafe { KillTimer(hwnd, TIMER_RECONCILE) };
        crate::log::line("tray: icon shown");
        true
    }

    /// Select the VERSION_4 callback format and remember whether
    /// it took: the callback handler honours exactly one click
    /// pair based on this (see WM_TRAY_CALLBACK).
    fn set_version(state: &State, data: &NOTIFYICONDATAW) {
        // SAFETY: data identifies our icon; uVersion is set.
        let ok = unsafe { Shell_NotifyIconW(NIM_SETVERSION, data) } != 0;
        if ok {
            state.version4.set(true);
        } else {
            // Do NOT clear version4 on failure: for an icon
            // already in VERSION_4 mode (the NIM_MODIFY
            // refresh path) a transient SETVERSION failure
            // does not change the shell's callback format,
            // and clearing the flag would make the handler
            // honour the legacy click pair while the shell
            // keeps sending VERSION_4 messages — a dead tray.
            // A fresh icon starts with version4 false, so a
            // genuine legacy shell still reads as legacy.
            crate::log::line(&format!(
                "tray: NIM_SETVERSION failed; keeping version4={}",
                state.version4.get()
            ));
        }
    }

    fn remove_icon(state: &State, hwnd: HWND) -> bool {
        if !state.icon_added.get() {
            return true;
        }
        let data = notify_data(state, hwnd);
        // SAFETY: cbSize/hWnd/uID identify the icon to remove.
        if unsafe { Shell_NotifyIconW(NIM_DELETE, &data) } == 0 {
            // Keep icon_added set: the icon is (probably) still
            // in the tray, and pretending otherwise desyncs
            // every later show/hide. The reconcile timer
            // retries the delete while hidden is desired.
            crate::log::line(&format!("tray: NIM_DELETE failed (error {})", unsafe {
                GetLastError()
            }));
            schedule_reconcile(state, hwnd);
            return false;
        }
        state.icon_added.set(false);
        state.version4.set(false);
        state.reconcile_attempts.set(0);
        // SAFETY: our own window and timer id.
        unsafe { KillTimer(hwnd, TIMER_RECONCILE) };
        crate::log::line("tray: icon hidden");
        true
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
        // Find OUR window: title match alone could pick another
        // app's window that happens to share the title, so the
        // owning process must be this one.
        struct Search {
            title: Vec<u16>,
            pid: u32,
            found: HWND,
        }
        extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> i32 {
            // Same FFI rule as wnd_proc: never unwind into
            // EnumWindows. A panic stops the enumeration.
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                enum_proc_inner(hwnd, lparam)
            })) {
                Ok(result) => result,
                Err(_) => {
                    crate::log::line("tray: window search panicked; stopping");
                    0
                }
            }
        }

        fn enum_proc_inner(hwnd: HWND, lparam: LPARAM) -> i32 {
            // SAFETY: lparam is the Search from show_app_window,
            // alive for the whole EnumWindows call.
            let search = unsafe { &mut *(lparam as *mut Search) };
            let mut pid: u32 = 0;
            // SAFETY: plain query on an enumerated window.
            unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
            if pid != search.pid {
                return 1;
            }
            let mut buf = [0u16; 256];
            // SAFETY: buffer length passed matches the buffer.
            let n = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
            if n > 0 && buf[..n as usize] == search.title[..search.title.len() - 1] {
                search.found = hwnd;
                return 0;
            }
            1
        }
        let mut search = Search {
            title: wide(crate::ui::WINDOW_TITLE),
            pid: std::process::id(),
            found: null_mut(),
        };
        // SAFETY: enum_proc only touches `search` via lparam.
        unsafe { EnumWindows(Some(enum_proc), &mut search as *mut Search as LPARAM) };
        let hwnd = search.found;
        if hwnd.is_null() {
            crate::log::line("tray: app window not found");
            return;
        }
        // SAFETY: our own process's window.
        unsafe {
            ShowWindow(hwnd, SW_SHOW);
            // Restore only a minimised window: SW_RESTORE on a
            // maximised window would un-maximise it.
            if IsIconic(hwnd) != 0 {
                ShowWindow(hwnd, SW_RESTORE);
            }
            SetForegroundWindow(hwnd);
        }
    }

    fn show_menu(state: &State, hwnd: HWND) {
        if state.menu_open.get() {
            // A menu is already tracking (its modal loop pumps
            // messages, so a second right-click can re-enter
            // here): never stack a second menu.
            return;
        }
        state.menu_open.set(true);
        // Reset even if the menu/wake path panics (caught in
        // wnd_proc): a stuck menu_open would refuse every
        // later right-click for the life of the tray.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            show_menu_inner(state, hwnd)
        }));
        state.menu_open.set(false);
        if result.is_err() {
            crate::log::line("tray: menu handling panicked");
        }
    }

    fn show_menu_inner(state: &State, hwnd: HWND) {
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
        // The embedded .ico resource (id 1 in assets/app.rc) is
        // the shipped icon at the shell's chosen size — no
        // downscale, no alpha-format guessing. Owned: destroy
        // it when the tray quits.
        // SAFETY: null name = this process's executable module;
        // resource id 1 is the ICON in app.rc.
        // MAKEINTRESOURCE(1): the integer IS the resource id.
        #[allow(clippy::manual_dangling_ptr)]
        let embedded = unsafe {
            LoadImageW(
                GetModuleHandleW(std::ptr::null()),
                1usize as *const u16,
                IMAGE_ICON,
                ICON_SIZE as i32,
                ICON_SIZE as i32,
                LR_DEFAULTCOLOR,
            )
        };
        if !embedded.is_null() {
            return Some((embedded as HICON, true));
        }
        crate::log::line("tray: embedded icon resource failed to load; PNG fallback");
        let (rgba, size, _) = super::super::icon_rgba();
        let small = super::super::downscale(&rgba, size, ICON_SIZE);
        let expected = (ICON_SIZE * ICON_SIZE * 4) as usize;
        if small.len() == expected && small.iter().skip(3).step_by(4).any(|a| *a != 0) {
            // RGBA → premultiplied BGRA: the DIB byte order,
            // with colour scaled by alpha as icon alpha
            // blending expects (straight alpha fringes).
            let mut bgra = Vec::with_capacity(expected);
            for px in small.as_chunks::<4>().0 {
                let a = u32::from(px[3]);
                let premul = |c: u8| ((u32::from(c) * a + 127) / 255) as u8;
                bgra.extend_from_slice(&[premul(px[2]), premul(px[1]), premul(px[0]), px[3]]);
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

#[cfg(test)]
mod tests {
    use super::{internal_msg_authorized, tray_names};

    #[test]
    fn internal_tray_messages_need_the_process_token() {
        // Regression: WM_APP+2/3/4 (show/hide icon, quit
        // tray thread) were honoured from any sender that
        // found the tray window by class/title.
        assert!(internal_msg_authorized(0x1234, 0x1234));
        assert!(!internal_msg_authorized(0, 0x1234), "default wParam");
        assert!(!internal_msg_authorized(0x1235, 0x1234), "wrong token");
        assert!(
            !internal_msg_authorized(0, 0),
            "zero token never authorizes"
        );
    }

    #[test]
    fn tray_names_carry_the_folder_hash() {
        let (class_a, title_a) = tray_names(0x1111);
        let (class_b, title_b) = tray_names(0x2222);
        assert_ne!(class_a, class_b, "two copies, two tray classes");
        assert_ne!(title_a, title_b);
        assert!(class_a.starts_with("AetherVaultTrayWindow-"));
        assert!(title_a.starts_with("AetherVault Tray "));
        assert_eq!(tray_names(0x1111), (class_a, title_a), "stable per folder");
    }
}
