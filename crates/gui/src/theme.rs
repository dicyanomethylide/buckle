use gpui::{Hsla, Window, WindowAppearance, rgb, rgba};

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
            WindowAppearance::Dark | WindowAppearance::VibrantDark => Self::dark(),
            WindowAppearance::Light | WindowAppearance::VibrantLight => Self::light(),
        }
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
