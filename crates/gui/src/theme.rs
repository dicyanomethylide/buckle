use block2::StackBlock;
use gpui::{Hsla, Rgba, Window, WindowAppearance, rgb, rgba};
use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::AnyObject;
use objc2::{class, msg_send};
use std::cell::Cell;
use std::ffi::CStr;

/// Colours for the current light or dark appearance.
#[derive(Clone, Copy)]
pub struct Theme {
    pub background: Hsla,
    pub sidebar: Hsla,
    pub card: Hsla,
    pub control: Hsla,
    pub control_hover: Hsla,
    pub segment: Hsla,
    pub border: Hsla,
    pub text: Hsla,
    pub secondary: Hsla,
    pub accent: Hsla,
    pub on_accent: Hsla,
    pub selection: Hsla,
    pub good: Hsla,
    pub warning: Hsla,
    pub scroll_bar: Hsla,
    pub error: Hsla,
}

impl Theme {
    pub fn of(window: &Window) -> Self {
        match window.appearance() {
            WindowAppearance::Dark | WindowAppearance::VibrantDark => {
                Self::dark().with_accent(system_accent(c"NSAppearanceNameDarkAqua"), 0.35)
            }
            WindowAppearance::Light | WindowAppearance::VibrantLight => {
                Self::light().with_accent(system_accent(c"NSAppearanceNameAqua"), 0.25)
            }
        }
    }

    /// Keeps the built-in blue if macOS doesn't say.
    fn with_accent(mut self, accent: Option<Rgba>, selection: f32) -> Self {
        if let Some(accent) = accent {
            self.accent = accent.into();
            self.on_accent = text_on(accent).into();
            self.selection = self.accent.opacity(selection);
        }
        self
    }

    fn light() -> Self {
        Theme {
            background: rgb(0xfafafb).into(),
            sidebar: rgb(0xededf0).into(),
            card: rgb(0xffffff).into(),
            control: rgb(0xe3e3e8).into(),
            control_hover: rgb(0xd8d8de).into(),
            segment: rgb(0xffffff).into(),
            border: rgba(0x0000001a).into(),
            text: rgb(0x1d1d1f).into(),
            secondary: rgb(0x5f5f64).into(),
            accent: rgb(0x0064d6).into(),
            on_accent: rgb(0xffffff).into(),
            selection: rgba(0x0064d640).into(),
            good: rgb(0x18783a).into(),
            warning: rgb(0x8a4b00).into(),
            scroll_bar: rgba(0x00000040).into(),
            error: rgb(0xc4261d).into(),
        }
    }

    fn dark() -> Self {
        Theme {
            background: rgb(0x1e1e20).into(),
            sidebar: rgb(0x28282b).into(),
            card: rgb(0x2a2a2d).into(),
            control: rgb(0x3a3a3e).into(),
            control_hover: rgb(0x47474c).into(),
            segment: rgb(0x68686e).into(),
            border: rgba(0xffffff1a).into(),
            text: rgb(0xf2f2f4).into(),
            secondary: rgb(0xa6a6ac).into(),
            accent: rgb(0x0a6fe0).into(),
            on_accent: rgb(0xffffff).into(),
            selection: rgba(0x4a9dff59).into(),
            good: rgb(0x4cc972).into(),
            warning: rgb(0xffc266).into(),
            scroll_bar: rgba(0xffffff40).into(),
            error: rgb(0xff7a70).into(),
        }
    }
}

/// The accent color from System Settings, as it looks in the appearance called `name`.
fn system_accent(name: &CStr) -> Option<Rgba> {
    let found = Cell::new(None);
    let read = || {
        // SAFETY: the types match the documented methods.
        found.set(unsafe {
            let color: Retained<AnyObject> = msg_send![class!(NSColor), controlAccentColor];
            let space: Retained<AnyObject> = msg_send![class!(NSColorSpace), sRGBColorSpace];
            let color: Option<Retained<AnyObject>> =
                msg_send![&*color, colorUsingColorSpace: &*space];
            color.map(|color| {
                let red: f64 = msg_send![&*color, redComponent];
                let green: f64 = msg_send![&*color, greenComponent];
                let blue: f64 = msg_send![&*color, blueComponent];
                Rgba { r: red as f32, g: green as f32, b: blue as f32, a: 1. }
            })
        });
    };
    // SAFETY: as above. The block is only called before the method returns.
    autoreleasepool(|_| unsafe {
        let name: Option<Retained<AnyObject>> =
            msg_send![class!(NSString), stringWithUTF8String: name.as_ptr()];
        let appearance: Option<Retained<AnyObject>> =
            msg_send![class!(NSAppearance), appearanceNamed: &*name?];
        let read = StackBlock::new(read);
        let _: () = msg_send![&*appearance?, performAsCurrentDrawingAppearance: &*read];
        Some(())
    })?;
    found.get()
}

/// White like in macOS, unless it would be hard to read, as on yellow.
fn text_on(accent: Rgba) -> Rgba {
    let linear = |c: f32| if c <= 0.04045 { c / 12.92 } else { ((c + 0.055) / 1.055).powf(2.4) };
    let luminance =
        0.2126 * linear(accent.r) + 0.7152 * linear(accent.g) + 0.0722 * linear(accent.b);
    // The contrast that accessibility guidelines ask for in controls and large text.
    if 1.05 / (luminance + 0.05) >= 3. { rgb(0xffffff) } else { rgb(0x1d1d1f) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accent_comes_from_macos_and_text_on_it_is_readable() {
        for name in [c"NSAppearanceNameAqua", c"NSAppearanceNameDarkAqua"] {
            let accent = system_accent(name).unwrap();
            assert!([accent.r, accent.g, accent.b].iter().all(|c| (0. ..=1.).contains(c)));
            println!("{name:?}: {accent:?}");
        }
        assert_eq!(text_on(rgb(0x007aff)), rgb(0xffffff));
        assert_eq!(text_on(rgb(0xffcc00)), rgb(0x1d1d1f));
    }
}
