//! Receives OS "open file" events (such as double-clicking a `.bcase` file in
//! macOS Finder) and queues them for the main `App` loop.
//!
//! On Windows and Linux, the OS passes double-clicked `.bcase` paths as CLI
//! arguments (handled in `DemoOpts::from_args`). On macOS, Finder sends an
//! `odoc` (`kAEOpenDocuments`) AppleEvent instead, which we capture here via
//! `NSAppleEventManager` without touching winit's application delegate.

use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use eframe::egui;

static PENDING_FILES: OnceLock<Mutex<Vec<PathBuf>>> = OnceLock::new();
static REPAINT_CTX: OnceLock<Mutex<Option<egui::Context>>> = OnceLock::new();

fn queue() -> &'static Mutex<Vec<PathBuf>> {
    PENDING_FILES.get_or_init(|| Mutex::new(Vec::new()))
}

fn repaint_ctx() -> &'static Mutex<Option<egui::Context>> {
    REPAINT_CTX.get_or_init(|| Mutex::new(None))
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn push_path(path: PathBuf) {
    if let Ok(mut q) = queue().lock() {
        q.push(path);
    }
    if let Ok(guard) = repaint_ctx().lock() {
        if let Some(ctx) = guard.as_ref() {
            ctx.request_repaint();
        }
    }
}

/// Register the egui context so incoming Finder open-file events wake the UI.
pub fn set_context(ctx: egui::Context) {
    if let Ok(mut guard) = repaint_ctx().lock() {
        *guard = Some(ctx);
    }
}

/// Drain any `.bcase` file paths delivered by the OS since the last poll.
pub fn take_pending() -> Vec<PathBuf> {
    queue()
        .lock()
        .map(|mut q| std::mem::take(&mut *q))
        .unwrap_or_default()
}

/// Install the OS open-document handler once at process startup.
pub fn install() {
    #[cfg(target_os = "macos")]
    macos::install();
}

#[cfg(target_os = "macos")]
mod macos {
    use std::path::PathBuf;
    use std::sync::Once;

    use objc2::rc::Retained;
    use objc2::{define_class, msg_send, sel, AnyThread};
    use objc2_foundation::{NSAppleEventDescriptor, NSAppleEventManager, NSObject};

    // Four-character AppleEvent codes:
    // 'aevt' (kCoreEventClass), 'odoc' (kAEOpenDocuments), '----' (keyDirectObject)
    const K_CORE_EVENT_CLASS: u32 = u32::from_be_bytes(*b"aevt");
    const K_AE_OPEN_DOCUMENTS: u32 = u32::from_be_bytes(*b"odoc");
    const KEY_DIRECT_OBJECT: u32 = u32::from_be_bytes(*b"----");

    define_class!(
        #[unsafe(super(NSObject))]
        #[name = "BananalystOpenFileHandler"]
        struct OpenFileHandler;

        impl OpenFileHandler {
            #[unsafe(method(handleOpenDocuments:withReplyEvent:))]
            fn handle_open_documents(
                &self,
                event: &NSAppleEventDescriptor,
                _reply: &NSAppleEventDescriptor,
            ) {
                let direct: Option<Retained<NSAppleEventDescriptor>> = unsafe {
                    msg_send![event, paramDescriptorForKeyword: KEY_DIRECT_OBJECT]
                };
                let Some(direct) = direct else {
                    return;
                };
                let count = direct.numberOfItems();
                if count > 0 {
                    for idx in 1..=count {
                        if let Some(item) = direct.descriptorAtIndex(idx) {
                            extract_url(&item);
                        }
                    }
                } else {
                    extract_url(&direct);
                }
            }
        }
    );

    fn extract_url(desc: &NSAppleEventDescriptor) {
        if let Some(url) = desc.fileURLValue() {
            if let Some(path) = url.path() {
                super::push_path(PathBuf::from(path.to_string()));
            }
        }
    }

    pub fn install() {
        static INIT: Once = Once::new();
        INIT.call_once(|| {
            // SAFETY: Called once on the main thread during startup; the handler
            // object is intentionally leaked so NSAppleEventManager's unretained
            // target pointer remains valid for the lifetime of the process.
            unsafe {
                let handler: Retained<OpenFileHandler> = msg_send![OpenFileHandler::alloc(), init];
                let mgr = NSAppleEventManager::sharedAppleEventManager();
                let (): () = msg_send![
                    &*mgr,
                    setEventHandler: &*handler,
                    andSelector: sel!(handleOpenDocuments:withReplyEvent:),
                    forEventClass: K_CORE_EVENT_CLASS,
                    andEventID: K_AE_OPEN_DOCUMENTS
                ];
                std::mem::forget(handler);
            }
        });
    }
}
