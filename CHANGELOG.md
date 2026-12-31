# Changelog

## 2.3.5

## What's different since 2.3.4

### Added

- **Unverified writes say so.** If a saved vault cannot be verified by reading it back, AetherVault now warns you plainly instead of reporting plain success, including after creating a vault or upgrading it after unlock.
- **Erase reports leftovers.** Erasing now also sweeps stranded export temp files from Downloads, Desktop, and Documents, and names anything it could not remove.

### Changed

- **Import proof no longer resets lockout.** Decrypting a backup or an encrypted export with its own password no longer clears failed unlock attempts against your vault.
- **Password strength, honest about repeats.** Repeated or periodic passwords no longer score as strong just for being long, and a repeated common password is flagged at any length.
- **Damaged timer settings fall back.** A fractional auto-lock value in settings now falls back to the default instead of silently becoming "never".
- **Malformed backups refused early.** Exporting a backup from damaged vault data now fails plainly instead of producing a backup that could never be restored.

### Fixed

- **Clipboard cleanup, serialized.** Copying, clearing, and the timed clipboard sweep can no longer interleave in a way that strands a secret with no cleanup, text that cannot round-trip safely is refused, and clearing only removes the clipboard content AetherVault put there.
- **Auto-lock clears the clipboard.** Locking from the idle timer now clears a tracked copied secret exactly like locking by hand, and a save that was in flight when the vault locked no longer lands in the next session.
- **Backup copies verified before replacing.** A backup copy is checked to decrypt before it replaces a good one, and a foreign backup file is never overwritten silently.
- **Erase proof is the vault itself.** A beside-app vault copy is erased only when it is proven to be the same vault, not merely when the same password opens it.
- **Single-copy lock held.** The lock file is now held so it cannot be renamed or replaced under a running copy to let a second copy open the same vault.
- **Imports keep more, safely.** Bitwarden, 1Password, Proton, and generic CSV imports keep fields that were dropped across categories, keep the newest password history, deduplicate addresses and one-time-code secrets, and survive hostile oversized or deeply repeated files without hanging.
- **Search and audit edge cases.** Search no longer indexes secrets hidden in bare-host paths, handles Greek final sigma and non-Latin phone digits, and caps huge pasted queries, and the health audit handles unusual address shapes without slowing down.
- **Secrets wiped from memory.** Decrypted exports, one-time-code seeds, generated values, card digits, and recovery-key edits are wiped from intermediate copies instead of lingering in freed memory.
- **Update install checked twice.** A staged update file is rechecked by size and hash at install time, so a swapped file is never installed.
- **Lock screen races closed.** A finished unlock or recovery step no longer opens if the vault locked in the meantime, and undo history is cleared after those steps.

## 2.3.4

## What's different since 2.3.3

### Added

- **Both-vaults warning.** When a WinGet or Program Files copy finds vault copies in both its data folder and beside the app, and the beside-app copy looks newer and different, AetherVault now says so plainly and leaves that copy untouched instead of silently opening the older one.
- **Erase stays erased.** Erasing a vault now records that choice, so a migrated beside-app original can no longer bring the erased vault back on the next launch, and the erase wording says exactly what is removed and what may be kept.

### Changed

- **Master password typing, normalized.** Master passwords and recovery credentials are now compared in Unicode NFKC form, so the same password typed with equivalent characters opens the vault, and an older vault that opens with the raw form is healed to the normalized form.
- **Backup and export proof expires.** Re-entering your master password or recovery key to export a backup or CSV now covers only a short window instead of staying valid for the rest of the session.
- **Search keeps secrets out.** Search no longer matches text hidden inside full web addresses or values under sensitive labels, while titles, usernames, hosts, and ordinary fields still search as before.
- **WinGet wording, honestly.** The README now says the WinGet package is still awaiting approval and gives the portable download first, instead of presenting `winget install` as already live.

### Fixed

- **Auto-lock in the tray.** Hiding or minimizing AetherVault no longer counts the last shown frame as fresh activity every minute, so the idle timeout now locks the vault while it sits in the tray exactly as promised.
- **Migration and single-copy locks.** A failed migration, a partial migration, a look-alike managed folder, and WinGet link or custom-folder copies now classify and lock the folder that is really opened, so two copies cannot open different vaults or truncate each other's lock.
- **Tray messages checked.** Tray quit and hide messages from another program are no longer obeyed blindly, so an unrelated window message cannot close or hide AetherVault.
- **Wrong-source imports say so.** Choosing a Bitwarden or 1Password CSV under the wrong import source no longer imports blank logins as a success, Bitwarden JSON items no longer drop fields across categories silently, and a 1Password value like 007 is no longer mistaken for a login.
- **CSV export keeps your data.** Plain CSV export no longer loses fields it can carry, a passport number is no longer written as an SSN, and a 1999 expiry is no longer turned into 2099.
- **Backup restore cannot be backdated or future-dated.** A backup's unauthenticated export time can no longer resurrect older entries over newer ones, and a far-future timestamp no longer wins a restore by itself.
- **Credential change crash heals.** If changing your master password or recovery key is interrupted between the main vault and its backup copy, the split is now detected and healed instead of silently leaving one copy on the old credential.
- **Undo holds no secrets.** Undo history no longer keeps typed secrets after locking and no longer reverts edits made after the undone change.
- **Temp files swept fully.** Stranded export temp files are now swept from every folder AetherVault writes them to, including after a crash mid-export.
- **Clipboard and generator wiping.** A stalled clipboard clear no longer blocks locking, generated passwords and passphrases are wiped from every intermediate copy, and the clipboard reaper no longer holds a secret after the vault locks.
- **Update rollback respects a manual install.** Rolling back a failed update no longer undoes a newer copy you installed yourself, and the update-notes recheck now compares the notes you actually read.
- **Dialogs and screen readers.** The update dialog stays usable in a small window, and screen readers now get the full text of notes and dialog content that was previously skipped.

## 2.3.3

## What's different since 2.3.2

### Added

- **WinGet ready.** A copy installed with WinGet, or placed in Program Files, now keeps its vault, settings, log, and lock in `%LOCALAPPDATA%\AetherVault`, outside the folder WinGet replaces on upgrade and removes on uninstall, and a vault found beside the app is copied there once, checked byte for byte, with the original kept and a plain notice shown.

### Changed

- **WinGet copies update through WinGet.** A WinGet or Program Files copy still checks for new versions and shows the release notes, but it never replaces its own program: the Install button stays off with a plain message to close AetherVault and run `winget upgrade --id iK4w4.AetherVault --exact`, while a portable copy keeps installing updates itself exactly as before.
- **Dependency audit stays honest.** A new advisory names a library that sits in the lockfile but is compiled into neither the Windows nor the Linux build, with no compatible update yet, so it is allowed by name in `.cargo/audit.toml` with the proof and the removal condition written next to it, the same way the three older allowances are documented.
- **Where your vault lives, plainly.** The README and security policy now say which folder holds the vault for a portable copy and for a WinGet copy, and messages that named the old beside-the-app log and vault now name the data folder.

## 2.3.2

## What's different since 2.3.1

### Changed

- **Faster on large vaults.** The health check, duplicate detection on import, title sorting, search, opening, and saving all do far less repeated work, so a vault with thousands of entries stays responsive; the encryption itself is unchanged.
- **Security words, plainly.** The README and security policy now state exactly what changing your master password or recovery key does and does not protect, when the update check goes online, and which copies clear themselves from the clipboard and which one does not.
- **Everyday screens.** Focus and error rings and the favorite star read clearly in every palette, long chips and labels shorten instead of painting over neighbours, zoom ticks are easier to hit, and screen readers get the full text of paragraphs.

### Fixed

- **Auto-lock always armed.** Recovery screens no longer hold auto-lock off, and a freshly created or restored vault now locks on the idle timeout from the start instead of waiting until the vault screen has opened once.
- **Clipboard clearing never gives up.** A copied secret whose clear keeps failing is retried until it comes off the clipboard instead of being left there after a fixed number of tries, and a copy that cannot start its auto-clear now says so and takes the secret back instead of reporting success.
- **Generator history wiped.** Locking now wipes every copy of generated passwords and passphrases from memory, not just the visible list.
- **Backup export asks again.** Saving an encrypted backup now asks for your master password again, or your recovery key if that is how you unlocked, the same as a plain CSV export already did.
- **Restore keeps your newer entries.** A backup entry with a missing or far-future timestamp can no longer overwrite a newer local entry during restore.
- **Imports say what happened.** A 1Password file chosen under the wrong import source no longer reports a successful import of blank logins, and Proton entries whose web addresses arrive in a simpler shape keep those addresses instead of dropping them.
- **Update confirmation stays with its version.** An older running copy can no longer confirm a newer update or delete its rollback journal, an update left waiting for confirmation no longer wedges the next check, and a half-copied replacement program is recognized and recovered instead of ignored.
- **Odd command lines.** Starting AetherVault with arguments that are not valid text no longer crashes it.
- **Lists and titles.** Arrow keys and Tab move through entry lists the standard way, an entry with a blank title reads as Untitled everywhere instead of leaving empty rows and headings, and small count badges no longer clip their numbers.

## 2.3.1

## What's different since 2.3.0

### Changed

- **Update dialog layout.** The title now says which phase you are in, the version line shows where you are updating from and to with the download size, and the title and buttons stay in place while the release notes scroll in their own area, so a long changelog reads in a calm column instead of filling the window.
- **Release notes typography.** Section headings, bold leads, hanging-indent bullets, and steadier line spacing make long notes easier to scan in both light and dark mode.

### Fixed

- **Notes scroll is visible.** The notes scrollbar now shows at rest instead of only on hover, the first heading no longer sits tight under the version line, and the dialog keeps its buttons reachable at 100%, 125%, and 150% zoom and in a small window.

## 2.3.0

## What's different since 2.2.0

### Added

- **Settings, remade.** Security, Appearance, and Backup & Import now sit in clear sections with plain explanations: Updates shows your version, when it last checked, and a View changes button, appearance shows the light and dark choices and every palette as colour swatches, and backup, import, and CSV export each say exactly what the file holds before you save it.
- **Health check finds more.** Expired and expiring cards, cards with an expiry or number that cannot be read, and two-factor secrets that cannot make a code are now their own findings, and search understands words like expired, expiring, invalid, favorite, and 2fa.
- **CSV export warnings.** Saving a plain CSV now tells you when a card expiry cannot be carried in that format or a value needed a protective apostrophe, instead of changing those cells silently.

### Changed

- **Update words, plainly.** The banner, the release-notes dialog, and every installing, verifying, restart, and failure state now say what is happening, what happens to your vault, and what to do next, and a dismissed update stays waiting in Settings instead of disappearing.
- **Zoom resizes with you.** Changing interface zoom now grows or shrinks the window by the same ratio, within the usual size limits, so the layout keeps its shape instead of folding into a narrower one.
- **Keyboard and focus.** Dialogs, menus, dropdowns, tabs, switches, and sliders share one keyboard behavior: focus is always visible, Escape closes only the top layer, Enter never confirms something it just opened, and arrow keys move through lists, menus, and options the same way everywhere.

### Fixed

- **Vault and backup safety.** A backup copy that could not be updated now warns you after the save instead of staying silent, auto-lock and clipboard-delay changes only take effect once they are saved, a failed save puts the screen back to what is on disk, and saving a backup, CSV, or recovery key over a protected file name now explains why nothing was saved.
- **Update hardening.** The release address, every redirect, the download size and checksum, and the downloaded program itself are all checked before anything is replaced, a release that changed since you read its notes is shown again instead of installed unseen, cancelling cleans up after itself, and an interrupted install is detected on the next start and the previous version restored with a plain notice.
- **Windows behavior.** The tray, the single running copy, save dialogs, and clipboard clearing were hardened against stuck menus, second copies, protected file names, and copies landing at the exact moment the vault locks.
- **Imports keep more, honestly.** Bitwarden, 1Password, Proton, LastPass, KeePassXC, Dashlane, Safari, Chrome, Firefox, and generic CSV imports keep more fields, dates, hidden values, and warnings, trashed items stay trashed, empty or damaged files say so instead of importing nothing, and invisible-only values no longer land as real data.
- **Search, codes, and generator.** Search finds entries by category, phone digits, card state, and two-factor state, Steam and authenticator secrets decode in more of the shapes other apps issue, and generated passwords and passphrases report exact strength for the way they were made.
- **Everyday screens.** Settings, health check, generator, lists, dialogs, menus, and notices line up on one spacing system, long names shorten instead of painting over neighbours, selected and hovered rows keep readable contrast in every palette, and messages say what happened in plain words.

## 2.2.0

## What's different since 2.1.0

### Added

- **Updates.** AetherVault can check GitHub for a newer release when it starts (on by default, turn it off in Settings, Security), shows the release notes before anything is downloaded, and installs only when you click Install update: the download must come from this project's own release page and match its published SHA-256 checksum, your vault locks first and reopens locked, the previous version is kept until the new one has opened your vault and is restored automatically after repeated failed starts, and your vault file is never changed by an update.

### Changed

- **Network, honestly.** The update check is the only network request AetherVault makes: it asks GitHub for the latest release, tells GitHub the app version, and, only after you click Install update, downloads that release. The checksum proves the download matches what GitHub published for this project, so the safety of an update rests on this project's GitHub account. Nothing about your vault is ever sent, and turning automatic checks off stops the app going online on its own; a manual check still goes online when you click it.
- **Recovery key safety.** The recovery key made when you first create your vault now gets the same protection as a later one: AetherVault will not quit until you confirm you saved it, and it is shown again after locking until then.

### Fixed

- **Update safety.** An update can now only come from this project's own release download, every redirect on the way is checked, oversized or stalled downloads stop instead of hanging, cancelling works until the final swap, an install interrupted mid-swap is detected on the next start and the previous version is restored, and a failed restart after installing no longer traps you in a window that will not close.
- **Vault safety.** A weaker old backup copy that could not be updated now warns you instead of staying silent, saving refuses when the vault file changed on disk since you unlocked instead of overwriting the newer copy, and a secret copied at the exact moment the vault locks is cleared instead of staying on the clipboard.
- **Imports keep more.** An empty tags column no longer hides an entry's folder, a second web address or two-factor secret under a different column name is kept instead of dropped, names survive a CSV export and re-import on every entry type, and the import preview shows everything that was skipped, with passkey warnings counted honestly.
- **Health check layout.** The nine health check cards now wrap onto two rows instead of running off the right edge of the window, and problem rows that could stay invisible at normal window sizes now paint, so every count and problem is visible.
- **Locking wipes more.** Locking now wipes every entry field, the search index, and generator history leftovers from memory, and search for expired cards stays correct when the month changes while the vault is open.

## 2.1.0

### Added

- **Recovery key safety hold.** A newly made recovery key is kept safe across locking and hiding until you confirm you saved it, and the app will not quit while it is still unconfirmed.

### Changed

- **Smoother controls.** Switches, checkboxes and tab chips now glide instead of snapping, with the same layout and the same instant response.
- **Smaller and cleaner inside.** Unused code and libraries were removed, dependencies updated, and messages that still used technical words now say things plainly.

### Fixed

- **Steam codes.** Some valid Steam secrets produced wrong codes; they now decode exactly as issued, including secrets pasted inside a setup link.
- **Password changes.** Strengthening an older vault no longer leaves the weaker copy in the backup file, a backup copy that cannot be updated now stops the change with a clear message instead of failing silently, and a damaged main file can no longer roll your entries back to an older copy.
- **Imports and backups.** Retrying an import after a save failure now really saves instead of claiming everything was already there, large vaults can restore their own backups again, restore messages count added and updated entries honestly, and more fields survive imports from other apps.
- **Editor and exports.** One wrong password no longer bricks saving an entry, and an export can no longer finish writing secrets after the vault has auto-locked.
- **Clipboard and secret fields.** Copied secrets are tracked and cleared even when clearing first fails, the clear button can no longer wipe a recovery key you just copied, and undo history no longer keeps typed secrets after locking.
- **Search, generator, and health check.** Secrets inside web addresses are no longer searchable, the password strength figure is now exact, and merging duplicates keeps the health check honest.
- **Damaged vault recovery.** If the main vault file is damaged and the backup copy opens, AetherVault now says recent changes may be missing, and saving or changing your password repairs the main file instead of failing every time.
- **Imports keep more.** Extra fields, duplicate fields, password history, note-only rows and unknown columns now survive imports from other apps instead of being dropped quietly.
- **Keyboard and dialogs.** Enter can no longer confirm a dialog it just opened, keyboard zoom stays inside the Settings range, only one dropdown opens at a time, and notices no longer cover dialog buttons.

## 2.0.2

### Added

- **Grouped sidebar.** Navigation now sits in soft grouped cards — your views, Categories, and Tools — with clear rows, counts, and a calm selected state. It adapts to any window size: roomy on tall windows, tighter on short ones, and a grouped icon rail on narrow windows, with Lock Vault and support always in reach.

### Changed

- **Fresh start look.** A new install opens in light mode on the violet theme at 125 % zoom, sized so the whole layout fits comfortably. Your saved theme, palette, and zoom are never changed by an update, and everything stays changeable in Settings.

### Fixed

- **Tray and locking.** The tray menu no longer opens twice on right-click, auto-lock no longer wipes a recovery key you are still reading, and several lockout and guessing protections that could be bypassed or silently disabled now hold.
- **Password and recovery changes.** Changing your password or recovery key no longer leaves the old one alive in the backup copy of the vault file, and a save that landed can no longer report that nothing changed.
- **Imports and exports.** Imports no longer skip a newer entry just because the password matches, and no longer drop fields silently in any format. CSV export keeps card PINs, tags, and hidden fields, and everything round-trips cleanly. Two-factor secrets that validated but failed — including Steam codes that came out wrong — now work.
- **Duplicates, erase, and health check.** Merging duplicates can no longer lose passwords or two-factor codes, erase verifies that files are really gone (and works on a damaged vault), and health-check counts are honest.
- **Clipboard and everyday controls.** Copied secrets clear reliably, dead toggles and reveal buttons work, the editor asks before discarding unsaved changes, keyboard focus can always move on, and messages say what happened in plain words.

## 2.0.1

A cleaner, calmer interface — same vault, same security, everything lined up and written in plain words.

- **Cleaner interface.** The sidebar footer is remade with a clear layout: Lock Vault, Hide to Tray, the credit line with Telegram and GitHub buttons, and the support line, all aligned with room to breathe. The same tidy credit rows appear on the lock screen and in the narrow sidebar.
- **Sharper icons and logo.** Every icon now draws with smooth edges at any size, and the app mark is drawn fresh instead of shrinking a picture, so it stays clean in light and dark themes and at every zoom level.
- **No more overlapping controls.** Settings dropdowns and several other rows that touched or covered each other now keep a proper gap, stack neatly in narrow windows, and long names shorten instead of painting over their neighbours. Dialogs always fit the window.
- **Everything lined up.** Every screen now shares one spacing and alignment system: edges, labels, icons and buttons line up in clean columns, the support line sits on one line with the credit row, and the lock screen card and credit bar sit centred as one block at any window size. The logo tile is the same deep navy in light and dark themes.
- **Plain words everywhere.** Screens, errors, and messages now say things simply — what happened and what to do — with no technical jargon. Your passwords stay locked and encrypted on this computer, and only you can open them.

## 2.0.0

The whole app is now one native Rust program. There is no WebView, no HTML and no TypeScript left: the window, every screen and every neumorphic surface are painted by Rust code.

### What stayed the same

- **Vault file.** Format v3, field for field. 2.0.0 reads and writes exactly what 1.1.0 does; v2 vaults still open and are migrated to v3 the same way. The engine (`crypto`, `vault`, `errors`, `log`) is the 1.1.0 engine; the one deliberate change is that locking now also overwrites the strings in the session's parsed payload cache.
- **Cryptography.** Argon2id with the parameters stored in the vault, hostile parameters refused before deriving; XChaCha20-Poly1305 with a fresh nonce on every write; the authenticated header, so a tampered file reads as damaged, never as a wrong password; keys zeroized on lock, and the session's cached payload strings overwritten with them (copies made while unlocked are not guaranteed wiped); nothing secret logged or written in plain text.
- **Recovery keys.** Keys made by 1.1.0 unlock 2.0.0 vaults.
- **Backups.** `.aevbackup` v2 and v1 import; exports are v2, as before.
- **Saving.** Atomic writes with `vault.dat.bak`, verified after every write; if `vault.dat` is missing the backup copy opens.
- **Locking.** Growing lockout after wrong passwords, auto-lock after inactivity, manual lock, erase with the master password or recovery key checked by the engine.
- **Entries.** Logins, notes, cards, identities; custom fields (plain or hidden), tags, favorites, notes, trash with restore, password history with restore; search with the same accent folding and ranking.
- **Two-factor codes.** TOTP with 6, 7 or 8 digits and Steam Guard (including base64 secrets), with the live countdown ring.
- **Generator.** Random characters and passphrases from the full 7,776-word EFF list, honest entropy for what was generated, the same strength meter for typed passwords.
- **Health audit.** Weak, reused, duplicate, insecure http, missing 2FA (including passwordless sites), per-entry mute; same scoring.
- **Clipboard.** Copied entry secrets clear after the time you choose and are kept out of clipboard history and cloud clipboard. The master password and recovery key copy without auto-clear and stay out of cloud clipboard, so they can be pasted where needed; clear them from Windows clipboard history (Win+V) when done.
- **Imports.** Bitwarden (including password-protected exports), 1Password, Proton Pass, LastPass, KeePassXC, Chrome, Firefox, Safari, Dashlane and generic CSV; nothing is dropped silently — anything that has no field of its own lands in the entry's notes.
- **Look.** Neumorphic surfaces, shadows, switches, sliders, dropdowns, the custom right-click menu and title bar, no browser chrome, the same screens, 17 palettes (Classic plus 16) in light and dark, zoom from 80 to 150 %.
- **Tray.** Hide to tray, lock and quit from the tray menu; closing the window quits.
- **Log.** Events only, in `aethervault.log` next to the exe.
- **Zero network.** No telemetry, no update checks, no connections.

### What got better

- **Startup.** One native process, with no browser engine to load before the window appears.
- **Unlock and every key derivation** run off the interface thread, so the window never freezes while Argon2 works.
- **Typing and search** stay instant on large vaults: the list only draws the rows on screen, and audit work runs in the background.
- **Memory.** One process instead of the app plus its browser engine.
- **Sidebar** fits every section at the default window size.
- **Card details** lay out cleanly at every width.
- **Crash safety.** A fault on one screen is logged and that frame is dropped; the open vault and any unsaved editor keep their state, and the vault file stays exactly as last saved.

### What changed on purpose

- **Typing CONFIRM** is required for every destructive action: Delete Forever, Empty Trash, Erase Local Vault and Reset local vault.
- **Credit and support.** "v2.0.0 · Made by iK4w4" with Telegram and GitHub buttons sits next to the version, and "Support: @AskKawaBot" is always visible, the lock screen included.
- **One control per job.** Imports use one format list with Choose File… and Paste Text… instead of a pair of buttons per format; the editor has one Generate button whose options only set parameters; the empty list explains New Entry instead of repeating it.
- **No long scrolling screens.** The health audit has Findings, Duplicates and Muted tabs under a fixed score header; settings are Security, Appearance and Backup & Import tabs; the entry editor has Details and Tags, Fields & Notes tabs.
- **Text and buttons have more depth.** Glyphs are drawn from smooth, unhinted outlines with sub-pixel placement, so edges are no longer stepped. Every piece of text and every icon casts a soft one-pixel drop shadow toward the lower right, the same light direction as the surfaces; muted text gets less so it stays crisp. Buttons add a tight contact shadow that deepens on hover, and accent and danger buttons cast a soft glow in their own colour. Pressed buttons stay flat.
- **Narrow windows** fold the sidebar into an icon rail instead of a slide-out drawer.
- **Theme, palette and zoom** are stored per device in `aethervault.prefs.json` next to the exe, so the lock screen opens in your theme before the vault is unlocked.
