//! A hand-rolled braille spinner with zero dependencies.
//!
//! The spinner writes to stderr so it never pollutes stdout data. It
//! only animates when stderr is a terminal and the style allows color;
//! in every other case [`Spinner::start`] returns an inert handle with
//! the same API, so callers never branch on terminal state.

use std::io::{IsTerminal, Write as _};
use std::time::Duration;

use crate::style::Style;

/// Braille frames, cycled in order.
pub const FRAMES: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

/// Time between frames.
pub const FRAME_INTERVAL: Duration = Duration::from_millis(80);

/// Clear the current terminal line: carriage return plus erase-in-line.
const CLEAR_LINE: &str = "\r\u{1b}[2K";

/// The frame shown at `tick`, wrapping every [`FRAMES`] length ticks.
pub fn frame_at(tick: usize) -> char {
    let index = tick % FRAMES.len();
    match FRAMES.get(index) {
        Some(frame) => *frame,
        None => '⠋',
    }
}

/// Render one spinner frame as `<frame> <label>` (no carriage return;
/// the animation loop adds it).
pub fn render_frame(tick: usize, label: &str) -> String {
    format!("{} {label}", frame_at(tick))
}

/// A running spinner. Drop-in inert when animation is not possible.
pub struct Spinner {
    task: Option<tokio::task::JoinHandle<()>>,
    active: bool,
}

impl Spinner {
    /// Start spinning `label` on stderr.
    ///
    /// Spawns the animation task only when stderr is a terminal and
    /// `style` is in color mode. Otherwise the returned spinner is
    /// inert: it writes nothing while running, but [`Spinner::stop`]
    /// still prints its final line.
    pub fn start(style: Style, label: String) -> Spinner {
        let active = style.is_color() && std::io::stderr().is_terminal();
        if !active {
            return Spinner {
                task: None,
                active: false,
            };
        }
        let task = tokio::spawn(async move {
            let mut tick: usize = 0;
            let mut stderr = std::io::stderr();
            loop {
                let frame = render_frame(tick, &label);
                let _ = write!(stderr, "\r{frame}");
                let _ = stderr.flush();
                tick = tick.wrapping_add(1);
                tokio::time::sleep(FRAME_INTERVAL).await;
            }
        });
        Spinner {
            task: Some(task),
            active: true,
        }
    }

    /// Whether this spinner is actually animating.
    #[cfg(test)]
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Stop the spinner and print `final_line` to stderr.
    ///
    /// The animation task is aborted first, so nothing is written after
    /// this call returns. An active spinner clears its line before the
    /// final line; an inert spinner just prints the final line.
    pub async fn stop(self, final_line: String) {
        if let Some(task) = self.task {
            task.abort();
            let _ = task.await;
        }
        let mut stderr = std::io::stderr();
        if self.active {
            let _ = write!(stderr, "{CLEAR_LINE}");
        }
        let _ = writeln!(stderr, "{final_line}");
        let _ = stderr.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::style::{ColorMode, Style};

    #[test]
    fn spinner_frame_at_sequence_and_wrap() {
        for (tick, expected) in FRAMES.iter().enumerate() {
            assert_eq!(frame_at(tick), *expected, "tick {tick}");
        }
        assert_eq!(frame_at(10), FRAMES[0]);
        assert_eq!(frame_at(11), FRAMES[1]);
        assert_eq!(frame_at(25), FRAMES[5]);
    }

    #[test]
    fn spinner_render_frame_contains_frame_and_label() {
        let rendered = render_frame(3, "connecting");
        assert!(rendered.contains(FRAMES[3]), "rendered: {rendered}");
        assert!(rendered.contains("connecting"));
        assert_eq!(rendered, format!("{} connecting", FRAMES[3]));
    }

    #[tokio::test]
    async fn spinner_start_stop_plain_is_inert_and_fast() {
        let style = Style::with_truecolor(ColorMode::Plain, false);
        let spinner = Spinner::start(style, "working".to_owned());
        assert!(!spinner.is_active());
        spinner.stop("done".to_owned()).await;
    }
}
