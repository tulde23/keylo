//! Icon pictures from the phone, as on the desktop (app/src/iconImages.ts): a picture from the
//! phone, from an image address, or a website's own icon. The app resizes each to a 128×128 PNG
//! (expo-image-manipulator), then saves it here as an icon named "img…" for a secret or a folder.
//! It syncs to your other devices like one uploaded on the desktop.
//!
//! The two downloads are keylo-core's (site_icon.rs): https only, public addresses only, small size
//! limits, the image type judged from its bytes. They run on their own thread, so the app awaits them
//! instead of freezing for up to the 5-second timeout.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use crate::{ensure_unlocked, KeyloError, Result, Vault};

/// A value made on another thread, awaited without blocking the caller.
struct Background<T> {
    state: Arc<Mutex<(Option<T>, Option<Waker>)>>,
}

fn background<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Background<T> {
    let state = Arc::new(Mutex::new((None, None::<Waker>)));
    let shared = state.clone();
    std::thread::spawn(move || {
        let value = work();
        let mut s = shared.lock().unwrap();
        s.0 = Some(value);
        if let Some(w) = s.1.take() {
            w.wake();
        }
    });
    Background { state }
}

impl<T> Future for Background<T> {
    type Output = T;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        let mut s = self.state.lock().unwrap();
        match s.0.take() {
            Some(v) => Poll::Ready(v),
            None => {
                s.1 = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

fn failed(message: String) -> KeyloError {
    KeyloError::Failed { message }
}

/// The picture at an https address, as a data: URL (PNG, JPEG, GIF, WebP or ICO), for the app to
/// resize. Errors are written for people ("Use an address that starts with https://.").
#[uniffi::export]
pub async fn fetch_icon_image(url: String) -> Result<String> {
    background(move || keylo_core::site_icon::fetch_image(url.trim()).map(|i| i.data_url())).await.map_err(failed)
}

/// A website's own icon (its largest), as a data: URL, for the app to resize. Keylo contacts the
/// site once, only when you ask.
#[uniffi::export]
pub async fn site_icon(site: String) -> Result<String> {
    background(move || keylo_core::site_icon::site_icon(site.trim()).map(|i| i.data_url())).await.map_err(failed)
}

#[uniffi::export]
impl Vault {
    /// Saves a picture (a PNG, base64, at most 512 KB; the app makes it 128×128) as an icon. Returns
    /// its icon name ("img…") for set_secret_style or set_folder_style. The same picture always gets
    /// the same name.
    pub fn save_icon_image(&self, png_base64: String) -> Result<String> {
        use base64::Engine;
        ensure_unlocked()?;
        let png = base64::engine::general_purpose::STANDARD
            .decode(png_base64.trim())
            .map_err(|_| failed("That picture couldn't be read.".into()))?;
        Ok(keylo_core::icons::save_png(&png)?)
    }
}
