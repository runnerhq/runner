//! Semantic accessibility descriptions and computer-use input checks.
//!
//! Probes name the host API and return a headless fallback. They do
//! not connect to AT-SPI, UIA, or AXUIElement.

use serde::{Deserialize, Serialize};

/// Largest tree this process will walk.
pub const MAX_A11Y_NODES: usize = 1024;
/// Deepest node this process will walk. The root is depth 1.
pub const MAX_A11Y_DEPTH: u32 = 16;
/// Largest `TypeText` payload, in bytes.
pub const MAX_INPUT_TEXT: usize = 4096;

/// Rectangle in framebuffer pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct A11yRect {
    /// Left.
    pub x: i32,
    /// Top.
    pub y: i32,
    /// Width.
    pub w: u32,
    /// Height.
    pub h: u32,
}

/// One accessibility node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A11yNode {
    /// Stable id inside the tree.
    pub id: String,
    /// Role name (`button`, `text`, ...).
    pub role: String,
    /// Accessible name.
    pub name: String,
    /// Bounds in framebuffer pixels.
    pub bounds: A11yRect,
    /// Advertised actions.
    pub actions: Vec<String>,
    /// Children, in reading order.
    pub children: Vec<A11yNode>,
}

/// Host accessibility API, or a headless fallback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A11yProbe {
    /// `at-spi2`, `axuielement`, or `uia`.
    pub backend: String,
    /// True only when a live bus was attached. Always false here.
    pub available: bool,
    /// Why the live bus was not used.
    pub detail: String,
}

/// Pointer and keyboard actions the control plane will fence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ComputerInputAction {
    /// Single click.
    Click {
        /// CSS or framebuffer x, checked by the caller.
        x: f64,
        /// CSS or framebuffer y.
        y: f64,
        /// `left`, `middle`, or `right`.
        button: String,
    },
    /// Double click.
    DoubleClick {
        /// X.
        x: f64,
        /// Y.
        y: f64,
        /// Button name.
        button: String,
    },
    /// Pointer move.
    Move {
        /// X.
        x: f64,
        /// Y.
        y: f64,
    },
    /// Drag from one point to another.
    Drag {
        /// Start x.
        x: f64,
        /// Start y.
        y: f64,
        /// End x.
        x2: f64,
        /// End y.
        y2: f64,
        /// Button name.
        button: String,
    },
    /// Unicode text. Bounded by [`MAX_INPUT_TEXT`].
    TypeText {
        /// Text to type.
        text: String,
    },
    /// A named key (`Esc`, `Meta`, ...).
    PressKey {
        /// Key name.
        key: String,
    },
    /// Scroll deltas.
    Scroll {
        /// Origin x.
        x: f64,
        /// Origin y.
        y: f64,
        /// Horizontal ticks.
        dx: f64,
        /// Vertical ticks.
        dy: f64,
    },
}

/// Walk `root` and reject oversized trees.
pub fn validate_a11y_tree(root: &A11yNode) -> Result<(), String> {
    fn walk(node: &A11yNode, depth: u32, count: &mut usize) -> Result<(), String> {
        if depth > MAX_A11Y_DEPTH {
            return Err(format!("a11y tree deeper than {MAX_A11Y_DEPTH}"));
        }
        *count += 1;
        if *count > MAX_A11Y_NODES {
            return Err(format!("a11y tree larger than {MAX_A11Y_NODES} nodes"));
        }
        for child in &node.children {
            walk(child, depth + 1, count)?;
        }
        Ok(())
    }
    let mut count = 0;
    walk(root, 1, &mut count)
}

/// Name the platform API and stay headless.
pub fn probe_a11y_backend() -> A11yProbe {
    #[cfg(target_os = "linux")]
    let backend = "at-spi2";
    #[cfg(target_os = "macos")]
    let backend = "axuielement";
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let backend = "uia";
    A11yProbe {
        backend: backend.to_string(),
        available: false,
        detail: format!("{backend} headless fallback; no accessibility bus is opened"),
    }
}

fn finite_positive(name: &str, value: f64) -> Result<(), String> {
    if !value.is_finite() || value <= 0.0 {
        return Err(format!("{name} must be finite and positive"));
    }
    Ok(())
}

fn clamp_axis(value: f64, limit: u32) -> u32 {
    if value <= 0.0 {
        0
    } else if value >= f64::from(limit) {
        limit - 1
    } else {
        value.floor() as u32
    }
}

/// Map a CSS click into framebuffer pixels.
///
/// `dpr` is required to be finite and positive. Client and view are
/// both CSS pixels, so `dpr` cancels: `x = client_x / view_w * fb_w`.
/// The result is clamped into `0..fb_w` and `0..fb_h`.
pub fn map_client_coords(
    client_x: f64,
    client_y: f64,
    view_w: f64,
    view_h: f64,
    fb_w: u32,
    fb_h: u32,
    dpr: f64,
) -> Result<(u32, u32), String> {
    if !client_x.is_finite() || !client_y.is_finite() {
        return Err("client coordinate must be finite".to_string());
    }
    finite_positive("view_w", view_w)?;
    finite_positive("view_h", view_h)?;
    finite_positive("dpr", dpr)?;
    if fb_w == 0 || fb_h == 0 {
        return Err("framebuffer size must be positive".to_string());
    }
    let x = client_x / view_w * f64::from(fb_w);
    let y = client_y / view_h * f64::from(fb_h);
    Ok((clamp_axis(x, fb_w), clamp_axis(y, fb_h)))
}

fn button_ok(button: &str) -> bool {
    matches!(button, "left" | "middle" | "right")
}

fn coord_ok(value: f64) -> bool {
    value.is_finite()
}

/// Reject oversized text, unknown buttons, and non-finite coordinates.
pub fn validate_computer_input(action: &ComputerInputAction) -> Result<(), String> {
    match action {
        ComputerInputAction::Click { x, y, button }
        | ComputerInputAction::DoubleClick { x, y, button } => {
            if !coord_ok(*x) || !coord_ok(*y) {
                return Err("pointer coordinate must be finite".to_string());
            }
            if !button_ok(button) {
                return Err(format!("unknown mouse button {button:?}"));
            }
        }
        ComputerInputAction::Move { x, y } => {
            if !coord_ok(*x) || !coord_ok(*y) {
                return Err("pointer coordinate must be finite".to_string());
            }
        }
        ComputerInputAction::Drag {
            x,
            y,
            x2,
            y2,
            button,
        } => {
            if !coord_ok(*x) || !coord_ok(*y) || !coord_ok(*x2) || !coord_ok(*y2) {
                return Err("pointer coordinate must be finite".to_string());
            }
            if !button_ok(button) {
                return Err(format!("unknown mouse button {button:?}"));
            }
        }
        ComputerInputAction::TypeText { text } => {
            if text.len() > MAX_INPUT_TEXT {
                return Err(format!("typed text exceeds {MAX_INPUT_TEXT} bytes"));
            }
        }
        ComputerInputAction::PressKey { key } => {
            if key.is_empty() || key.len() > 64 {
                return Err("key name must be 1..=64 bytes".to_string());
            }
        }
        ComputerInputAction::Scroll { x, y, dx, dy } => {
            if !coord_ok(*x) || !coord_ok(*y) || !coord_ok(*dx) || !coord_ok(*dy) {
                return Err("scroll coordinate must be finite".to_string());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(id: &str) -> A11yNode {
        A11yNode {
            id: id.to_string(),
            role: "button".to_string(),
            name: id.to_string(),
            bounds: A11yRect {
                x: 0,
                y: 0,
                w: 1,
                h: 1,
            },
            actions: vec!["press".to_string()],
            children: Vec::new(),
        }
    }

    #[test]
    fn coords_scale_and_clamp_and_dpr_cancels() {
        let a = map_client_coords(10.0, 5.0, 100.0, 50.0, 200, 100, 1.0).unwrap();
        let b = map_client_coords(10.0, 5.0, 100.0, 50.0, 200, 100, 2.0).unwrap();
        assert_eq!(a, (20, 10));
        assert_eq!(a, b);
        assert_eq!(
            map_client_coords(-4.0, 1000.0, 100.0, 50.0, 200, 100, 1.0).unwrap(),
            (0, 99)
        );
        assert!(map_client_coords(1.0, 1.0, 0.0, 10.0, 10, 10, 1.0).is_err());
        assert!(map_client_coords(f64::NAN, 1.0, 10.0, 10.0, 10, 10, 1.0).is_err());
        assert!(map_client_coords(1.0, 1.0, 10.0, 10.0, 10, 10, 0.0).is_err());
    }

    #[test]
    fn tree_bounds_reject_depth_and_width() {
        let mut node = leaf("root");
        for _ in 0..MAX_A11Y_DEPTH {
            node = A11yNode {
                children: vec![node],
                ..leaf("wrap")
            };
        }
        assert!(validate_a11y_tree(&node).unwrap_err().contains("deeper"));
        let wide = A11yNode {
            children: (0..MAX_A11Y_NODES).map(|i| leaf(&i.to_string())).collect(),
            ..leaf("root")
        };
        assert!(validate_a11y_tree(&wide).unwrap_err().contains("larger"));
        assert!(validate_a11y_tree(&leaf("ok")).is_ok());
    }

    #[test]
    fn input_validation_rejects_bad_buttons_and_long_text() {
        assert!(validate_computer_input(&ComputerInputAction::Click {
            x: 1.0,
            y: 2.0,
            button: "left".to_string(),
        })
        .is_ok());
        assert!(validate_computer_input(&ComputerInputAction::Click {
            x: 1.0,
            y: 2.0,
            button: "nope".to_string(),
        })
        .is_err());
        assert!(validate_computer_input(&ComputerInputAction::TypeText {
            text: "x".repeat(MAX_INPUT_TEXT + 1),
        })
        .unwrap_err()
        .contains("4096"));
        assert!(validate_computer_input(&ComputerInputAction::Move {
            x: f64::INFINITY,
            y: 0.0,
        })
        .is_err());
    }

    #[test]
    fn probe_names_a_backend_and_stays_unavailable() {
        let probe = probe_a11y_backend();
        assert!(!probe.available);
        assert!(
            probe.backend == "at-spi2" || probe.backend == "axuielement" || probe.backend == "uia"
        );
    }
}
