//! Shared terminal styling for the whandlr CLI.
//!
//! A fixed, small palette: the WhatsApp green accent `#21C063` in
//! truecolor when the terminal supports it, plain ANSI green otherwise,
//! plus dim for secondary text, yellow for warnings, red for errors, and
//! bold for headers. No other colors are used anywhere in the CLI.
//! When color is off (piped output, `NO_COLOR`, a dumb terminal, the
//! `--no-color` flag, or JSON mode) every method returns its input
//! unchanged, so plain output never contains escape codes.
//!
//! The only decorative symbols the CLI uses are the check mark and the
//! bullet defined here, plus the braille spinner frames in `spinner.rs`.

/// Escape character introducing every ANSI sequence used here.
#[cfg(test)]
const ESC: &str = "\u{1b}";
/// Reset all attributes.
const RESET: &str = "\u{1b}[0m";
/// Bold, used for headers.
const BOLD: &str = "\u{1b}[1m";
/// Dim, used for secondary text and inactive states.
const DIM: &str = "\u{1b}[2m";
/// ANSI green, the fallback accent when truecolor is unavailable.
const GREEN: &str = "\u{1b}[32m";
/// ANSI yellow, used for warnings and transitional states.
const YELLOW: &str = "\u{1b}[33m";
/// ANSI red, used for errors and the logged out state.
const RED: &str = "\u{1b}[31m";
/// Truecolor form of the WhatsApp accent `#21C063`.
const ACCENT_TRUECOLOR: &str = "\u{1b}[38;2;33;192;99m";

/// The check mark, one of the two text symbols the CLI may print.
pub const CHECK: &str = "✓";
/// The bullet, the other text symbol the CLI may print.
pub const BULLET: &str = "•";

/// Whether styled output may emit ANSI escape codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColorMode {
    /// Emit ANSI escape codes.
    Color,
    /// Emit plain text only, never any escape codes.
    Plain,
}

/// Decide the color mode from explicit inputs.
///
/// Returns [`ColorMode::Plain`] when the output is not a terminal, when
/// `NO_COLOR` is set, when the terminal is dumb, when the user passed a
/// no-color flag, or when JSON output was requested. Otherwise returns
/// [`ColorMode::Color`].
pub fn detect_color(
    is_tty: bool,
    no_color_env: bool,
    term_dumb: bool,
    no_color_flag: bool,
    json: bool,
) -> ColorMode {
    if !is_tty || no_color_env || term_dumb || no_color_flag || json {
        ColorMode::Plain
    } else {
        ColorMode::Color
    }
}

/// True when `COLORTERM` advertises truecolor support.
pub fn color_term_is_truecolor(value: Option<&str>) -> bool {
    match value {
        Some(raw) => raw.contains("truecolor") || raw.contains("24bit"),
        None => false,
    }
}

/// Whether the current process environment reports a truecolor terminal,
/// read from `COLORTERM`.
pub fn detect_truecolor() -> bool {
    color_term_is_truecolor(std::env::var("COLORTERM").ok().as_deref())
}

/// Decide the color mode for the interactive menu from both streams.
///
/// The menu reads input from stdin but renders styled output to
/// stdout, so stdout is the stream whose terminal-ness decides whether
/// escape codes may be emitted: a terminal stdin with redirected
/// stdout must still yield [`ColorMode::Plain`]. The stdin value is
/// part of the decision inputs so callers pass both honestly; it does
/// not enable color on its own.
pub fn menu_detect_color(
    stdin_is_tty: bool,
    stdout_is_tty: bool,
    no_color_env: bool,
    term_dumb: bool,
    no_color_flag: bool,
    json: bool,
) -> ColorMode {
    let _ = stdin_is_tty;
    detect_color(stdout_is_tty, no_color_env, term_dumb, no_color_flag, json)
}

/// Menu color mode from the process environment, keyed on stdout
/// (see [`menu_detect_color`]).
pub fn menu_detect_from_env(
    stdin_is_tty: bool,
    stdout_is_tty: bool,
    no_color_flag: bool,
    json: bool,
) -> ColorMode {
    let no_color_env = std::env::var_os("NO_COLOR").is_some();
    let term_dumb = match std::env::var("TERM") {
        Ok(term) => term == "dumb",
        Err(_) => false,
    };
    menu_detect_color(
        stdin_is_tty,
        stdout_is_tty,
        no_color_env,
        term_dumb,
        no_color_flag,
        json,
    )
}

/// A styling handle: a color mode plus whether truecolor is available.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Style {
    mode: ColorMode,
    truecolor: bool,
}

impl Style {
    /// Build a style for `mode`, detecting truecolor from `COLORTERM`.
    pub fn new(mode: ColorMode) -> Self {
        Self {
            mode,
            truecolor: detect_truecolor(),
        }
    }

    /// Build a style with an explicit truecolor capability, for tests and
    /// for callers that already probed the terminal themselves.
    #[cfg(test)]
    pub fn with_truecolor(mode: ColorMode, truecolor: bool) -> Self {
        Self { mode, truecolor }
    }

    /// A plain style that never emits escape codes.
    #[cfg(test)]
    pub fn plain() -> Self {
        Self {
            mode: ColorMode::Plain,
            truecolor: false,
        }
    }

    /// Whether styled output is enabled at all.
    pub fn is_color(&self) -> bool {
        self.mode == ColorMode::Color
    }

    fn wrap(&self, code: &str, text: &str) -> String {
        if self.mode == ColorMode::Plain {
            text.to_owned()
        } else {
            format!("{code}{text}{RESET}")
        }
    }

    fn accent_code(&self) -> &'static str {
        if self.truecolor {
            ACCENT_TRUECOLOR
        } else {
            GREEN
        }
    }

    /// The WhatsApp green accent, used for highlights and primary marks.
    pub fn accent(&self, text: &str) -> String {
        self.wrap(self.accent_code(), text)
    }

    /// Dim secondary text.
    pub fn dim(&self, text: &str) -> String {
        self.wrap(DIM, text)
    }

    /// Success text, rendered in the accent color.
    pub fn ok(&self, text: &str) -> String {
        self.accent(text)
    }

    /// Warning text, rendered yellow.
    pub fn warn(&self, text: &str) -> String {
        self.wrap(YELLOW, text)
    }

    /// Error text, rendered red.
    pub fn err(&self, text: &str) -> String {
        self.wrap(RED, text)
    }

    /// Bold text, used for headers.
    pub fn bold(&self, text: &str) -> String {
        self.wrap(BOLD, text)
    }

    /// Render a session state word in its fixed color: `online` in the
    /// accent, `offline` and `stopped` dim, `pairing`, `created`, and
    /// `connecting` yellow, `logged_out` red, anything else plain.
    pub fn status_word(&self, state: &str) -> String {
        match state {
            "online" => self.accent(state),
            "offline" | "stopped" => self.dim(state),
            "pairing" | "created" | "connecting" => self.warn(state),
            "logged_out" => self.err(state),
            _ => text_plain(self.mode, state),
        }
    }

    /// Left-align `text` in a field of `width` Unicode scalar values,
    /// padding with spaces on the right. Text longer than `width` is
    /// returned unchanged. Works the same in both color modes; callers
    /// pad plain text before styling it.
    pub fn pad(&self, text: &str, width: usize) -> String {
        pad_str(text, width)
    }
}

fn text_plain(mode: ColorMode, text: &str) -> String {
    let _ = mode;
    text.to_owned()
}

/// Left-align `text` in a field of `width` Unicode scalar values.
pub fn pad_str(text: &str, width: usize) -> String {
    let len = text.chars().count();
    if len >= width {
        text.to_owned()
    } else {
        let mut out = String::from(text);
        for _ in len..width {
            out.push(' ');
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn style_detect_color_matrix() {
        assert_eq!(
            detect_color(true, false, false, false, false),
            ColorMode::Color
        );
        assert_eq!(
            detect_color(true, true, false, false, false),
            ColorMode::Plain,
            "NO_COLOR forces plain"
        );
        assert_eq!(
            detect_color(true, false, false, false, true),
            ColorMode::Plain,
            "json forces plain"
        );
        assert_eq!(
            detect_color(false, false, false, false, false),
            ColorMode::Plain,
            "non-tty forces plain"
        );
        assert_eq!(
            detect_color(true, false, true, false, false),
            ColorMode::Plain,
            "dumb terminal forces plain"
        );
        assert_eq!(
            detect_color(true, false, false, true, false),
            ColorMode::Plain,
            "no-color flag forces plain"
        );
    }

    #[test]
    fn style_menu_mode_follows_stdout_not_stdin() {
        // Regression (fix cycle 6, B3): the menu used to build its
        // style with a hardcoded tty flag after checking only stdin,
        // so a terminal stdin with stdout redirected to a pipe or file
        // still received ANSI escape codes.
        assert_eq!(
            menu_detect_color(true, false, false, false, false, false),
            ColorMode::Plain,
            "piped stdout must be plain even when stdin is a terminal"
        );
        assert_eq!(
            menu_detect_color(false, false, false, false, false, false),
            ColorMode::Plain
        );
        assert_eq!(
            menu_detect_color(true, true, false, false, false, false),
            ColorMode::Color,
            "both streams on a terminal keeps color"
        );
        assert_eq!(
            menu_detect_color(false, true, false, false, false, false),
            ColorMode::Color,
            "stdout on a terminal is what enables color"
        );
        // The other plain triggers still apply on the menu path.
        assert_eq!(
            menu_detect_color(true, true, true, false, false, false),
            ColorMode::Plain,
            "NO_COLOR forces plain"
        );
        assert_eq!(
            menu_detect_color(true, true, false, true, false, false),
            ColorMode::Plain,
            "dumb terminal forces plain"
        );
    }

    #[test]
    fn style_plain_mode_has_no_escape_codes() {
        let style = Style::plain();
        for rendered in [
            style.accent("x"),
            style.dim("x"),
            style.ok("x"),
            style.warn("x"),
            style.err("x"),
            style.bold("x"),
            style.status_word("online"),
            style.status_word("offline"),
            style.status_word("logged_out"),
        ] {
            assert!(
                !rendered.contains(ESC),
                "plain output leaked ESC: {rendered:?}"
            );
        }
        assert_eq!(style.accent("hello"), "hello");
        assert_eq!(style.status_word("online"), "online");
    }

    #[test]
    fn style_color_mode_uses_accent_and_dim() {
        let style = Style::with_truecolor(ColorMode::Color, true);
        let online = style.status_word("online");
        assert!(
            online.contains(ACCENT_TRUECOLOR),
            "online must use the truecolor accent: {online:?}"
        );
        assert!(online.contains("online"));
        assert!(online.ends_with(RESET));
        let offline = style.status_word("offline");
        assert!(offline.contains(DIM), "offline must be dim: {offline:?}");
        let fallback = Style::with_truecolor(ColorMode::Color, false);
        assert!(
            fallback.accent("x").contains(GREEN),
            "without truecolor the accent falls back to ANSI green"
        );
        assert!(fallback.status_word("pairing").contains(YELLOW));
        assert!(fallback.status_word("logged_out").contains(RED));
        assert_eq!(fallback.status_word("backoff"), "backoff");
    }

    #[test]
    fn style_truecolor_detection() {
        assert!(color_term_is_truecolor(Some("truecolor")));
        assert!(color_term_is_truecolor(Some("24bit")));
        assert!(!color_term_is_truecolor(Some("")));
        assert!(!color_term_is_truecolor(None));
    }

    #[test]
    fn style_pad_aligns_by_characters() {
        let style = Style::plain();
        assert_eq!(style.pad("ab", 5), "ab   ");
        assert_eq!(style.pad("abcde", 3), "abcde");
        assert_eq!(style.pad("", 2), "  ");
        assert_eq!(style.pad("héllo", 7), "héllo  ");
        assert_eq!(pad_str("•", 3), "•  ");
    }
}
