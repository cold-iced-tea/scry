use gpui::{prelude::*, *};
use scry_core::{Drawing, Font, Ink, Scene, Target};
use std::rc::Rc;

#[derive(Clone)]
pub struct Fonts {
    pub display: SharedString,
    pub small_caps: SharedString,
    pub mono: SharedString,
}

impl Global for Fonts {}

impl Fonts {
    fn font_for(&self, font: Font) -> SharedString {
        match font {
            Font::Display => self.display.clone(),
            Font::SmallCaps => self.small_caps.clone(),
            Font::Mono => self.mono.clone(),
        }
    }
}

const MAX_DASH_SEGMENTS: usize = 4_096;
pub(crate) const MAX_PAINTED_RAW_BYTES: usize = 16_384;
pub(crate) const MAX_PAINTED_TEXT_CHARS: usize = 1_024;

/// Strictly clamp alpha into `[0.0, 1.0]`, failing closed to `0.0` on non-finite (`NaN`/`Inf`).
pub(crate) fn clamp_alpha(alpha: f32) -> f32 {
    if alpha.is_finite() {
        alpha.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

/// Sanitize painted text: bound raw input and shaped output length, strip ANSI/C1/OSC/DCS/SOS/PM/APC
/// escape sequences, replace line/tab separators with spaces, and strip all Unicode control, BiDi,
/// invisible, and Tag characters.
pub(crate) fn sanitize_painted_text(raw: &str) -> String {
    let bounded_raw = if raw.len() > MAX_PAINTED_RAW_BYTES {
        let mut end = MAX_PAINTED_RAW_BYTES;
        while end > 0 && !raw.is_char_boundary(end) {
            end -= 1;
        }
        &raw[..end]
    } else {
        raw
    };
    let mut clean = scry_core::sanitize_display_text(bounded_raw);
    if let Some((byte_idx, _)) = clean.char_indices().nth(MAX_PAINTED_TEXT_CHARS) {
        clean.truncate(byte_idx);
    }
    clean
}

fn valid_dash_pattern(dash: Option<[f32; 2]>) -> Option<[f32; 2]> {
    let [on, off] = dash?;
    let period = on + off;
    if on.is_finite()
        && off.is_finite()
        && period.is_finite()
        && on > 0.0
        && off > 0.0
        && period > 0.0
    {
        Some([on, off])
    } else {
        None
    }
}

/// Compute bounded dash segments for a polyline.
/// Returns `Some(segments)` when `dash` is valid and total dash segments fit within `max_segments`;
/// returns `None` when `dash` is absent, invalid (`<= 0.0` or non-finite), or exceeds `max_segments`
/// (signaling a safe fallback to a solid stroke).
pub(crate) fn compute_dash_segments(
    points: &[[f32; 2]],
    dash: Option<[f32; 2]>,
    max_segments: usize,
) -> Option<Vec<([f32; 2], [f32; 2])>> {
    let [on, off] = valid_dash_pattern(dash)?;
    if max_segments == 0 {
        return None;
    }
    let period = on + off;
    let mut estimated: usize = 0;
    for line in points.windows(2) {
        let [x, y] = line[0];
        let [x2, y2] = line[1];
        if !(x.is_finite() && y.is_finite() && x2.is_finite() && y2.is_finite()) {
            continue;
        }
        let len = (x2 - x).hypot(y2 - y);
        if !len.is_finite() || len <= 0.001 {
            continue;
        }
        let segs_f = (len / period).ceil();
        if !segs_f.is_finite() || segs_f > max_segments as f32 {
            return None;
        }
        estimated = estimated.saturating_add(segs_f as usize);
        if estimated > max_segments {
            return None;
        }
    }

    let mut out = Vec::with_capacity(estimated);
    for line in points.windows(2) {
        let [x, y] = line[0];
        let [x2, y2] = line[1];
        if !(x.is_finite() && y.is_finite() && x2.is_finite() && y2.is_finite()) {
            continue;
        }
        let dx = x2 - x;
        let dy = y2 - y;
        let len = dx.hypot(dy);
        if !len.is_finite() || len <= 0.001 {
            continue;
        }
        let mut at = 0.0_f32;
        while at < len {
            if out.len() >= max_segments {
                return None;
            }
            let end = (at + on).min(len);
            let t0 = (at / len).clamp(0.0, 1.0);
            let t1 = (end / len).clamp(0.0, 1.0);
            let p0 = [x + dx * t0, y + dy * t0];
            let p1 = [x + dx * t1, y + dy * t1];
            if !(p0[0].is_finite() && p0[1].is_finite() && p1[0].is_finite() && p1[1].is_finite()) {
                return None;
            }
            out.push((p0, p1));
            let next_at = at + period;
            if !next_at.is_finite() || next_at <= at {
                return None;
            }
            at = next_at;
        }
    }
    Some(out)
}

/// Validate selection halo centre and radius, returning `(cx, cy, r)` only when all values
/// and derived `Bounds` origin/max/diameter stay strictly finite.
pub(crate) fn valid_selection_halo(centre: [f32; 2], hit_radius: f32) -> Option<([f32; 2], f32)> {
    if !(centre[0].is_finite() && centre[1].is_finite() && hit_radius.is_finite()) {
        return None;
    }
    let r = (hit_radius + 4.0).max(16.0);
    let diam = r * 2.0;
    let min_x = centre[0] - r;
    let min_y = centre[1] - r;
    let max_x = centre[0] + r;
    let max_y = centre[1] + r;
    if !r.is_finite()
        || r <= 0.0
        || !diam.is_finite()
        || !min_x.is_finite()
        || !min_y.is_finite()
        || !max_x.is_finite()
        || !max_y.is_finite()
        || !(min_x + diam).is_finite()
        || !(min_y + diam).is_finite()
    {
        return None;
    }
    Some((centre, r))
}

/// Validate a polygon's vertices are all strictly finite; rejects the entire polygon when any
/// vertex is non-finite (never stitching phantom edges across `NaN`/`Inf` gaps) or fewer than 3 exist.
pub(crate) fn finite_poly_points(points: &[[f32; 2]]) -> Option<Vec<[f32; 2]>> {
    if points.len() < 3 || !points.iter().all(|&[x, y]| x.is_finite() && y.is_finite()) {
        return None;
    }
    Some(points.to_vec())
}

/// Validate a `Drawing::Keycap` rectangle (`at`, `size`, `font_size`), rejecting non-finite,
/// non-positive, or origin/extent-overflowing dims.
pub(crate) fn valid_keycap_rect(at: [f32; 2], dims: [f32; 2], font_size: f32) -> Option<([f32; 2], [f32; 2], f32)> {
    let [x, y] = at;
    let [w, h] = dims;
    let half_w = w * 0.5;
    let half_h = h * 0.5;
    let min_x = x - half_w;
    let min_y = y - half_h;
    let max_x = x + half_w;
    let max_y = y + half_h;
    let text_top = y - font_size * 0.65;
    if x.is_finite()
        && y.is_finite()
        && w.is_finite()
        && h.is_finite()
        && w > 0.0
        && h > 0.0
        && font_size.is_finite()
        && font_size > 0.0
        && min_x.is_finite()
        && min_y.is_finite()
        && max_x.is_finite()
        && max_y.is_finite()
        && (min_x + w).is_finite()
        && (min_y + h).is_finite()
        && text_top.is_finite()
        && (text_top + font_size).is_finite()
        && (y + font_size).is_finite()
    {
        Some(([x, y], [w, h], font_size))
    } else {
        None
    }
}

/// Validate a `Drawing::Dot` position and radius, rejecting non-finite, non-positive, or
/// origin/extent-overflowing radii.
pub(crate) fn valid_dot_rect(at: [f32; 2], radius: f32) -> Option<([f32; 2], f32)> {
    let [x, y] = at;
    let diam = radius * 2.0;
    let min_x = x - radius;
    let min_y = y - radius;
    let max_x = x + radius;
    let max_y = y + radius;
    if x.is_finite()
        && y.is_finite()
        && radius.is_finite()
        && radius > 0.0
        && diam.is_finite()
        && min_x.is_finite()
        && min_y.is_finite()
        && max_x.is_finite()
        && max_y.is_finite()
        && (min_x + diam).is_finite()
        && (min_y + diam).is_finite()
    {
        Some(([x, y], radius))
    } else {
        None
    }
}

/// Validate a `Drawing::Text` position and font size, rejecting non-finite, non-positive, or
/// baseline/extent-overflowing sizes.
pub(crate) fn valid_text_draw(at: [f32; 2], size: f32) -> Option<([f32; 2], f32)> {
    let [x, y] = at;
    let top = y - size;
    if x.is_finite()
        && y.is_finite()
        && size.is_finite()
        && size > 0.0
        && top.is_finite()
        && (y + size).is_finite()
        && (top + size).is_finite()
    {
        Some(([x, y], size))
    } else {
        None
    }
}

fn color(ink: Ink, alpha: f32) -> Rgba {
    Rgba {
        a: clamp_alpha(alpha),
        ..rgb(ink.hex())
    }
}

fn paint_path(
    window: &mut Window,
    origin: Point<Pixels>,
    points: &[[f32; 2]],
    width: f32,
    dash: Option<[f32; 2]>,
    color: Rgba,
) {
    if !width.is_finite() || width <= 0.0 || points.len() < 2 {
        return;
    }
    let mut pen = PathBuilder::stroke(px(width));
    let mut drew = false;
    if let Some(segments) = compute_dash_segments(points, dash, MAX_DASH_SEGMENTS) {
        for ([x1, y1], [x2, y2]) in segments {
            pen.move_to(origin + point(px(x1), px(y1)));
            pen.line_to(origin + point(px(x2), px(y2)));
            drew = true;
        }
    } else {
        let mut started = false;
        for &[x, y] in points {
            if !(x.is_finite() && y.is_finite()) {
                started = false;
                continue;
            }
            if !started {
                pen.move_to(origin + point(px(x), px(y)));
                started = true;
            } else {
                pen.line_to(origin + point(px(x), px(y)));
                drew = true;
            }
        }
    }
    if !drew {
        return;
    }
    if let Ok(path) = pen.build() {
        window.paint_path(path, color);
    }
}

pub fn render_scene(scene: Rc<Scene>, selected: Option<Target>, fonts: Fonts) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, cx| {
            window.paint_quad(fill(bounds, rgb(Ink::Paper.hex())));
            window.with_content_mask(Some(ContentMask { bounds }), |window| {
                let origin = bounds.origin;
                for item in &scene.items {
                    let is_sel = selected.is_some() && selected == item.target;
                    if is_sel && item.depth.is_finite() && item.depth > -500.0 {
                        if let Some(([cx_pos, cy_pos], r)) =
                            valid_selection_halo(item.centre, item.hit_radius)
                        {
                            window.paint_quad(
                                fill(
                                    Bounds::new(
                                        origin + point(px(cx_pos - r), px(cy_pos - r)),
                                        size(px(r * 2.0), px(r * 2.0)),
                                    ),
                                    color(Ink::Violet, 0.16),
                                )
                                .corner_radii(px(r)),
                            );
                        }
                    }
                    for drawing in &item.drawings {
                        match drawing {
                            Drawing::Path {
                                points,
                                ink,
                                alpha,
                                width,
                                dash,
                            } => {
                                paint_path(
                                    window,
                                    origin,
                                    points,
                                    *width,
                                    *dash,
                                    color(*ink, item.alpha * alpha),
                                );
                            }
                            Drawing::HexPath {
                                points,
                                hex,
                                alpha,
                                width,
                                dash,
                            } => {
                                let col = Rgba {
                                    a: clamp_alpha(item.alpha * alpha),
                                    ..rgb(*hex)
                                };
                                paint_path(window, origin, points, *width, *dash, col);
                            }
                            Drawing::Poly {
                                points,
                                fill_hex,
                                fill_alpha,
                                stroke_hex,
                                stroke_alpha,
                                stroke_width,
                            } => {
                                if let Some(finite_pts) = finite_poly_points(points) {
                                    let mut fill_pen = PathBuilder::fill();
                                    fill_pen.move_to(
                                        origin + point(px(finite_pts[0][0]), px(finite_pts[0][1])),
                                    );
                                    for &[x, y] in &finite_pts[1..] {
                                        fill_pen.line_to(origin + point(px(x), px(y)));
                                    }
                                    fill_pen.close();
                                    if let Ok(path) = fill_pen.build() {
                                        window.paint_path(
                                            path,
                                            Rgba {
                                                a: clamp_alpha(item.alpha * fill_alpha),
                                                ..rgb(*fill_hex)
                                            },
                                        );
                                    }
                                    if let Some(s_hex) = stroke_hex {
                                        let mut closed = finite_pts;
                                        closed.push(closed[0]);
                                        paint_path(
                                            window,
                                            origin,
                                            &closed,
                                            *stroke_width,
                                            None,
                                            Rgba {
                                                a: clamp_alpha(item.alpha * stroke_alpha),
                                                ..rgb(*s_hex)
                                            },
                                        );
                                    }
                                }
                            }
                            Drawing::Keycap {
                                at,
                                size: dims,
                                plate_hex,
                                border_hex,
                                fg_hex,
                                glyph,
                                font_size,
                            } => {
                                let Some(([x, y], [w, h], fsize)) =
                                    valid_keycap_rect(*at, *dims, *font_size)
                                else {
                                    continue;
                                };
                                let rect = Bounds::new(
                                    origin + point(px(x - w * 0.5), px(y - h * 0.5)),
                                    size(px(w), px(h)),
                                );
                                // Strictly opaque shield (`alpha >= 0.96` scaled by item_alpha) so
                                // background splines never contaminate OKLCH hue/patina!
                                let plate_col = Rgba {
                                    a: clamp_alpha(0.96 * item.alpha),
                                    ..rgb(*plate_hex)
                                };
                                let border_col = Rgba {
                                    a: clamp_alpha(item.alpha),
                                    ..rgb(*border_hex)
                                };
                                window.paint_quad(
                                    quad(
                                        rect,
                                        Corners::all(px(4.0)),
                                        plate_col,
                                        Edges::all(px(1.2)),
                                        border_col,
                                        BorderStyle::Solid,
                                    ),
                                );
                                let text = sanitize_painted_text(glyph);
                                if !text.is_empty() {
                                    let run = TextRun {
                                        len: text.len(),
                                        font: font(fonts.font_for(Font::Mono)),
                                        color: Rgba {
                                            a: clamp_alpha(item.alpha),
                                            ..rgb(*fg_hex)
                                        }
                                        .into(),
                                        background_color: None,
                                        underline: None,
                                        strikethrough: None,
                                    };
                                    let line = window.text_system().shape_line(
                                        text.into(),
                                        px(fsize),
                                        &[run],
                                        None,
                                    );
                                    let _ = line.paint(
                                        origin
                                            + point(
                                                px(x) - line.width / 2.0,
                                                px(y - fsize * 0.65),
                                            ),
                                        px(fsize),
                                        TextAlign::Left,
                                        None,
                                        window,
                                        cx,
                                    );
                                }
                            }
                            Drawing::Dot { at, radius, ink } => {
                                let Some(([x, y], r)) = valid_dot_rect(*at, *radius) else {
                                    continue;
                                };
                                let diameter = px(r * 2.0);
                                window.paint_quad(
                                    fill(
                                        Bounds::new(
                                            origin + point(px(x - r), px(y - r)),
                                            size(diameter, diameter),
                                        ),
                                        color(*ink, item.alpha),
                                    )
                                    .corner_radii(px(r)),
                                );
                            }
                            Drawing::Text {
                                at,
                                text,
                                ink,
                                font: face,
                                size: font_size,
                                centered,
                            } => {
                                if text.is_empty() {
                                    continue;
                                }
                                let Some(([x, y], fsize)) = valid_text_draw(*at, *font_size) else {
                                    continue;
                                };
                                let ink = if is_sel { Ink::ApricotBright } else { *ink };
                                let text = sanitize_painted_text(text);
                                if text.is_empty() {
                                    continue;
                                }
                                let run = TextRun {
                                    len: text.len(),
                                    font: font(fonts.font_for(*face)),
                                    color: color(ink, item.alpha).into(),
                                    background_color: None,
                                    underline: None,
                                    strikethrough: None,
                                };
                                let line = window.text_system().shape_line(
                                    text.into(),
                                    px(fsize),
                                    &[run],
                                    None,
                                );
                                let dx = if *centered { line.width / 2.0 } else { px(0.0) };
                                let _ = line.paint(
                                    origin + point(px(x) - dx, px(y - fsize)),
                                    px(fsize),
                                    TextAlign::Left,
                                    None,
                                    window,
                                    cx,
                                );
                            }
                        }
                    }
                }
            });
        },
    )
    .absolute()
    .size_full()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[::core::prelude::v1::test]
    fn bb_r14_0001_paint_path_dash_guards_and_segment_cap() {
        let pts = [[0.0_f32, 0.0], [100.0, 0.0]];
        // Non-positive, negative, and non-finite dash periods fall back to solid (None) immediately.
        assert!(compute_dash_segments(&pts, Some([0.0, 0.0]), MAX_DASH_SEGMENTS).is_none());
        assert!(compute_dash_segments(&pts, Some([-1.0, 1.0]), MAX_DASH_SEGMENTS).is_none());
        assert!(compute_dash_segments(&pts, Some([1.0, -0.5]), MAX_DASH_SEGMENTS).is_none());
        assert!(compute_dash_segments(&pts, Some([f32::NAN, 4.0]), MAX_DASH_SEGMENTS).is_none());
        assert!(compute_dash_segments(&pts, Some([4.0, f32::NAN]), MAX_DASH_SEGMENTS).is_none());
        assert!(
            compute_dash_segments(&pts, Some([f32::INFINITY, 4.0]), MAX_DASH_SEGMENTS).is_none()
        );
        assert!(compute_dash_segments(&pts, Some([0.0, 4.0]), MAX_DASH_SEGMENTS).is_none());

        // Extreme segment length (1e12) with small period exceeds cap and falls back to solid.
        let huge = [[0.0_f32, 0.0], [1.0e12, 0.0]];
        assert!(compute_dash_segments(&huge, Some([1.0, 1.0]), MAX_DASH_SEGMENTS).is_none());

        // Valid dash pattern within cap produces bounded dash segments.
        let segs = compute_dash_segments(&pts, Some([10.0, 10.0]), MAX_DASH_SEGMENTS)
            .expect("valid dash pattern");
        assert_eq!(segs.len(), 5);
        assert!((segs[0].0[0] - 0.0).abs() < 1e-4);
        assert!((segs[0].1[0] - 10.0).abs() < 1e-4);
    }

    #[::core::prelude::v1::test]
    fn bb_r14_0001_clamp_alpha_and_sanitize_painted_text() {
        assert_eq!(clamp_alpha(-0.5), 0.0);
        assert_eq!(clamp_alpha(0.0), 0.0);
        assert_eq!(clamp_alpha(0.42), 0.42);
        assert_eq!(clamp_alpha(1.8), 1.0);
        assert_eq!(clamp_alpha(f32::NAN), 0.0);
        assert_eq!(clamp_alpha(f32::INFINITY), 0.0);
        assert_eq!(clamp_alpha(f32::NEG_INFINITY), 0.0);

        let hostile = "ok\u{2028}line\u{2029}para\n\r\t\u{202E}bidi\u{2066}iso\u{200F}\x00\x1b[31m\u{FEFF}end";
        let clean = sanitize_painted_text(hostile);
        assert_eq!(clean, "ok line para   bidiisoend");
        assert!(!clean.chars().any(char::is_control));
        assert!(!clean.contains('\u{2028}'));
        assert!(!clean.contains('\u{2029}'));
    }

    #[::core::prelude::v1::test]
    fn r30_fuzz_0009_sanitize_painted_text_strips_c1_csi_osc8_dcs_and_invisible_tags() {
        let hostile = "ok \u{009B}31mRED \u{202E}bidi \x1b]8;;https://example.invalid\x1b\\link\x1b]8;;\x1b\\ \x1bPdcs_payload\x1b\\ \u{009D}0;title\x07 \u{00AD}\u{034F}\u{200B}\u{2800}\u{3164}\u{FE0F}\u{E0041}end";
        let clean = sanitize_painted_text(hostile);
        assert_eq!(clean, "ok RED bidi link   end");
        assert!(!clean.contains("31m"));
        assert!(!clean.contains("example.invalid"));
        assert!(!clean.contains("dcs_payload"));
        assert!(!clean.contains("title"));
    }

    #[::core::prelude::v1::test]
    fn r19_0001_geometry_guards_reject_non_finite_and_non_positive() {
        assert!(valid_selection_halo([f32::NAN, 0.0], 10.0).is_none());
        assert!(valid_selection_halo([0.0, f32::INFINITY], 10.0).is_none());
        assert!(valid_selection_halo([0.0, 0.0], f32::NAN).is_none());
        assert!(valid_selection_halo([0.0, 0.0], f32::INFINITY).is_none());
        assert_eq!(valid_selection_halo([10.0, 20.0], 5.0), Some(([10.0, 20.0], 16.0)));

        let poisoned_poly = [[0.0, 0.0], [f32::NAN, 1.0], [10.0, 0.0]];
        assert!(finite_poly_points(&poisoned_poly).is_none());
        let mixed_poly = [[0.0, 0.0], [f32::INFINITY, 1.0], [10.0, 0.0], [5.0, 8.0]];
        assert!(
            finite_poly_points(&mixed_poly).is_none(),
            "bb-r22-0010: non-finite vertex must reject whole polygon rather than stitching phantom edges"
        );
        let valid_poly = [[0.0, 0.0], [10.0, 0.0], [5.0, 8.0]];
        assert_eq!(finite_poly_points(&valid_poly).unwrap().len(), 3);

        assert!(valid_keycap_rect([f32::NAN, 0.0], [20.0, 20.0], 10.0).is_none());
        assert!(valid_keycap_rect([0.0, 0.0], [0.0, 20.0], 10.0).is_none());
        assert!(valid_keycap_rect([0.0, 0.0], [20.0, -1.0], 10.0).is_none());
        assert!(valid_keycap_rect([0.0, 0.0], [20.0, 20.0], 0.0).is_none());
        assert!(valid_keycap_rect([0.0, 0.0], [20.0, 20.0], f32::NAN).is_none());
        assert!(valid_keycap_rect([10.0, 10.0], [20.0, 20.0], 11.0).is_some());

        assert!(valid_dot_rect([0.0, 0.0], 0.0).is_none());
        assert!(valid_dot_rect([0.0, 0.0], -3.0).is_none());
        assert!(valid_dot_rect([0.0, 0.0], f32::MAX).is_none()); // radius * 2.0 overflows to Inf
        assert!(valid_dot_rect([f32::NEG_INFINITY, 0.0], 4.0).is_none());
        assert!(valid_dot_rect([5.0, 6.0], 4.0).is_some());

        assert!(valid_text_draw([0.0, 0.0], 0.0).is_none());
        assert!(valid_text_draw([0.0, 0.0], -10.0).is_none());
        assert!(valid_text_draw([0.0, f32::NAN], 12.0).is_none());
        assert!(valid_text_draw([5.0, 6.0], 12.0).is_some());
    }

    #[::core::prelude::v1::test]
    fn r26_fuzz_0001_dash_overflow_and_geometry_derived_bounds_guards() {
        // Large finite segment with large dash period must not overflow dx * end to Inf.
        let large = [[0.0_f32, 0.0], [1.0e20, 0.0]];
        let segs = compute_dash_segments(&large, Some([5.0e19, 5.0e19]), MAX_DASH_SEGMENTS)
            .expect("large finite 1-segment dash should remain finite");
        assert_eq!(segs.len(), 1);
        assert!(segs[0].0[0].is_finite() && segs[0].0[1].is_finite());
        assert!(segs[0].1[0].is_finite() && segs[0].1[1].is_finite());
        assert!((segs[0].1[0] - 5.0e19).abs() / 5.0e19 < 1e-5);

        // Derived Bounds origin/diameter overflows must be rejected cleanly.
        assert!(valid_selection_halo([0.0, 0.0], f32::MAX * 0.6).is_none());
        assert!(valid_selection_halo([-f32::MAX, 0.0], f32::MAX * 0.25).is_none());
        assert!(valid_keycap_rect([-f32::MAX, 0.0], [f32::MAX, 20.0], 10.0).is_none());
        assert!(valid_keycap_rect([0.0, -f32::MAX], [20.0, 20.0], f32::MAX).is_none());
        assert!(valid_dot_rect([-f32::MAX, 0.0], f32::MAX * 0.25).is_none());
        assert!(valid_text_draw([0.0, -f32::MAX], f32::MAX).is_none());
    }

    #[::core::prelude::v1::test]
    fn bb_r22_0010_paint_invisible_tags_poly_reject_rect_add_overflow_text_cap_and_zero_off_dash() {
        // 1. Block ZW / soft-hyphen / Mongolian vowel sep / word-joiner / interlinear / Unicode-Tag chars.
        let spoof = "safe\u{200B}\u{200D}\u{00AD}\u{180E}\u{2060}\u{2064}\u{FFF9}\u{FFFB}\u{E0041}_ok";
        assert_eq!(sanitize_painted_text(spoof), "safe_ok");

        // 2. Bound shaped text length against multi-megabyte labels (both raw byte cap and char cap).
        let huge = "a".repeat(2 * 1024 * 1024);
        let bounded = sanitize_painted_text(&huge);
        assert_eq!(bounded.chars().count(), MAX_PAINTED_TEXT_CHARS);

        // 3. Do NOT stitch phantom polygons across NaN/Inf vertices.
        let nan_mid = [[0.0, 0.0], [10.0, 0.0], [f32::NAN, 5.0], [10.0, 10.0], [0.0, 10.0]];
        let inf_mid = [[0.0, 0.0], [10.0, 0.0], [10.0, f32::INFINITY], [0.0, 10.0]];
        assert!(finite_poly_points(&nan_mid).is_none());
        assert!(finite_poly_points(&inf_mid).is_none());
        let clean_quad = [[0.0, 0.0], [10.0, 0.0], [10.0, 10.0], [0.0, 10.0]];
        assert_eq!(finite_poly_points(&clean_quad).unwrap().len(), 4);

        // 4. Positive-side '+' overflow checks in rect validators (x - r finite, x + r -> Inf).
        assert!(valid_selection_halo([f32::MAX, 0.0], f32::MAX * 0.25).is_none());
        assert!(valid_selection_halo([0.0, f32::MAX], f32::MAX * 0.25).is_none());
        assert!(valid_keycap_rect([f32::MAX, 0.0], [f32::MAX, 20.0], 10.0).is_none());
        assert!(valid_keycap_rect([0.0, f32::MAX], [20.0, f32::MAX], 10.0).is_none());
        assert!(valid_keycap_rect([0.0, f32::MAX], [20.0, 20.0], f32::MAX).is_none());
        assert!(valid_dot_rect([f32::MAX, 0.0], f32::MAX * 0.25).is_none());
        assert!(valid_dot_rect([0.0, f32::MAX], f32::MAX * 0.25).is_none());
        assert!(valid_text_draw([0.0, f32::MAX], f32::MAX).is_none());

        // 5. Reject off == 0.0 dash pattern so solid lines are not fragmented into 4096 1-px segments.
        let pts = [[0.0_f32, 0.0], [100.0, 0.0]];
        assert!(valid_dash_pattern(Some([1.0, 0.0])).is_none());
        assert!(compute_dash_segments(&pts, Some([1.0, 0.0]), MAX_DASH_SEGMENTS).is_none());
        assert!(valid_dash_pattern(Some([1.0, 1.0])).is_some());
    }
}
