//! The thin OS layer: everything Windows-specific lives here.
//! Other targets get the minimal behaviour needed to develop and
//! test the UI (no tray, no native dialogs).

pub mod files;
pub mod instance;
pub mod open;
pub mod time;
pub mod tray;

/// Decode the bundled PNG icon to RGBA.
pub fn icon_rgba() -> (Vec<u8>, u32, u32) {
    const ICON: &[u8] = include_bytes!("../../assets/icon.png");
    let decoder = png::Decoder::new(std::io::Cursor::new(ICON));
    let Ok(mut reader) = decoder.read_info() else {
        return (vec![0; 4], 1, 1);
    };
    let Some(size) = reader.output_buffer_size() else {
        return (vec![0; 4], 1, 1);
    };
    let mut buf = vec![0; size];
    let Ok(info) = reader.next_frame(&mut buf) else {
        return (vec![0; 4], 1, 1);
    };
    buf.truncate(info.buffer_size());
    (buf, info.width, info.height)
}

/// Box-filter downscale of a square RGBA image (tray sizes).
/// A source smaller than the target (including `icon_rgba`'s 1×1
/// corrupt-PNG fallback) is nearest-neighbour sampled up instead of
/// indexed out of bounds; a malformed buffer yields transparency.
pub fn downscale(rgba: &[u8], size: u32, target: u32) -> Vec<u8> {
    if target == 0 {
        return Vec::new();
    }
    if size == 0 || rgba.len() < (size as usize) * (size as usize) * 4 {
        return vec![0; (target as usize) * (target as usize) * 4];
    }
    let mut out = Vec::with_capacity((target * target * 4) as usize);
    if size < target {
        for y in 0..target {
            for x in 0..target {
                let i = (((y * size / target) * size + (x * size / target)) * 4) as usize;
                out.extend_from_slice(&rgba[i..i + 4]);
            }
        }
        return out;
    }
    let f = (size / target).max(1);
    for y in 0..target {
        for x in 0..target {
            let mut acc = [0u32; 4];
            for dy in 0..f {
                for dx in 0..f {
                    let i = (((y * f + dy) * size + (x * f + dx)) * 4) as usize;
                    for c in 0..4 {
                        acc[c] += u32::from(rgba[i + c]);
                    }
                }
            }
            out.extend(acc.iter().map(|v| (v / (f * f)) as u8));
        }
    }
    out
}

/// Caps Lock state, for the "Caps Lock is on" hint on password fields.
#[cfg(windows)]
pub fn caps_lock_on() -> bool {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, VK_CAPITAL};
    // Async state, not GetKeyState: the latter reflects this
    // thread's message-queue snapshot, which goes stale when
    // Caps Lock is toggled while another window has focus.
    // For a toggle key the low bit is the toggled state.
    // SAFETY: GetAsyncKeyState has no preconditions.
    unsafe { GetAsyncKeyState(i32::from(VK_CAPITAL)) & 1 == 1 }
}

#[cfg(not(windows))]
pub fn caps_lock_on() -> bool {
    false
}
