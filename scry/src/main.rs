mod cli;
mod paint;
mod repo_view;
mod scry_view;

use crate::cli::{
    decode_cli_args_os, load_proof, parse_cli, run_headless_digest, run_headless_watch,
    write_stdout_line, CliMode, VERSION,
};
use crate::paint::Fonts;
use crate::repo_view::RepoView;
use crate::scry_view::ScryView;
use gpui::*;
use scry_core::index_git_repo;
use std::borrow::Cow;
use std::path::Path;

const FONT_IM_FELL: &[u8] = include_bytes!("../../assets/fonts/IMFellEnglish-Regular.ttf");
const FONT_IM_FELL_SC: &[u8] = include_bytes!("../../assets/fonts/IMFellEnglishSC-Regular.ttf");
const FONT_JETBRAINS_MONO: &[u8] = include_bytes!("../../assets/fonts/JetBrainsMono-Regular.ttf");

fn display_available() -> bool {
    std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
}

fn reduced_motion_enabled() -> bool {
    std::env::var("SCRY_REDUCED_MOTION")
        .or_else(|_| std::env::var("SUMMONR_REDUCED_MOTION"))
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"))
}

fn register_fonts(cx: &App) -> Fonts {
    let _ = cx.text_system().add_fonts(vec![
        Cow::Borrowed(FONT_IM_FELL),
        Cow::Borrowed(FONT_IM_FELL_SC),
        Cow::Borrowed(FONT_JETBRAINS_MONO),
    ]);
    let installed = cx.text_system().all_font_names();
    let pick = |candidates: &[&str], fallback: &str| -> SharedString {
        candidates
            .iter()
            .find(|name| installed.iter().any(|f| f == *name))
            .copied()
            .unwrap_or(fallback)
            .into()
    };
    Fonts {
        display: pick(&["IM FELL English", "IM Fell English"], "serif"),
        small_caps: pick(
            &[
                "IM FELL English SC",
                "IM Fell English SC",
                "IM FELL English",
            ],
            "serif",
        ),
        mono: pick(
            &[
                "JetBrains Mono",
                "JetBrainsMono Nerd Font",
                "DejaVu Sans Mono",
            ],
            "monospace",
        ),
    }
}

fn window_options(title: &str, app_id: &str, cx: &App) -> WindowOptions {
    WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
            None,
            size(px(1440.0), px(900.0)),
            cx,
        ))),
        titlebar: Some(TitlebarOptions {
            title: Some(SharedString::from(title.to_string())),
            ..Default::default()
        }),
        app_id: Some(app_id.to_string()),
        ..Default::default()
    }
}

fn main() {
    use std::io::Write;
    let raw_args = match decode_cli_args_os(std::env::args_os().skip(1)) {
        Ok(args) => args,
        Err(msg) => {
            let _ = writeln!(std::io::stderr(), "{msg}");
            std::process::exit(2);
        }
    };
    // Headless diff checkers (`scry verify --diff`, `scry gate-diff --diff`): shared contract.
    if let Some((first, rest)) = raw_args.split_first() {
        if scry_core::change_check::CHANGE_CHECK_COMMANDS.contains(&first.as_str()) {
            let out = scry_core::change_check::run_change_check_cli(first, rest);
            if !out.stderr.is_empty() {
                let _ = writeln!(std::io::stderr(), "{}", out.stderr);
            }
            if !out.stdout.is_empty() {
                if let Err(e) = write_stdout_line(&out.stdout) {
                    if e.kind() != std::io::ErrorKind::BrokenPipe {
                        let _ = writeln!(std::io::stderr(), "scry: failed writing stdout: {e}");
                    }
                    std::process::exit(if out.exit_code == 0 { 3 } else { out.exit_code });
                }
            }
            std::process::exit(out.exit_code);
        }
    }
    let mode = match parse_cli(&raw_args) {
        Ok(m) => m,
        Err(usage) => {
            let _ = writeln!(std::io::stderr(), "{usage}");
            std::process::exit(2);
        }
    };

    if let CliMode::Help(text) = mode {
        if let Err(e) = write_stdout_line(text) {
            if e.kind() != std::io::ErrorKind::BrokenPipe {
                let _ = writeln!(std::io::stderr(), "scry: failed writing stdout: {e}");
                std::process::exit(2);
            }
        }
        return;
    }

    if matches!(mode, CliMode::Version) {
        if let Err(e) = write_stdout_line(VERSION) {
            if e.kind() != std::io::ErrorKind::BrokenPipe {
                let _ = writeln!(std::io::stderr(), "scry: failed writing stdout: {e}");
                std::process::exit(2);
            }
        }
        return;
    }

    // Headless live streaming β₁ circuit breaker (`scry watch`) runs with ZERO display/GPU.
    if let CliMode::Watch { threshold, sock } = &mode {
        if let Err(e) = run_headless_watch(*threshold, sock.as_deref()) {
            let _ = writeln!(std::io::stderr(), "scry: {e}");
            std::process::exit(1);
        }
        return;
    }
    // Headless agent/daemon digest & divination modes run with ZERO display / Wayland / GPU.
    if matches!(
        mode,
        CliMode::DigestRepo { .. }
            | CliMode::CheckDiff { .. }
            | CliMode::DigestPetition(_)
            | CliMode::DigestFaultLines(_)
            | CliMode::DigestActuarial(_)
            | CliMode::DigestPoisonPill { .. }
            | CliMode::Pierce { .. }
            | CliMode::Fathom { .. }
            | CliMode::DigestTrace(_)
    ) {
        match run_headless_digest(&mode) {
            Ok((json, exit_code)) => {
                if let Err(e) = write_stdout_line(&json) {
                    if e.kind() == std::io::ErrorKind::BrokenPipe {
                        return;
                    }
                    let _ = writeln!(std::io::stderr(), "scry: failed writing stdout: {e}");
                    std::process::exit(2);
                }
                if exit_code != 0 {
                    std::process::exit(exit_code);
                }
                return;
            }
            Err(e) => {
                let _ = writeln!(std::io::stderr(), "scry: {e}");
                std::process::exit(2);
            }
        }
    }

    if !display_available() {
        eprintln!("scry: no graphical display found (neither WAYLAND_DISPLAY nor DISPLAY is set)");
        std::process::exit(1);
    }
    let reduced_motion = reduced_motion_enabled();

    match mode {
        CliMode::Repo { path, commits } => {
            let atlas = match index_git_repo(Path::new(&path), commits) {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("scry: {e}");
                    std::process::exit(1);
                }
            };
            let title = format!("Scry Atlas · {}", atlas.name);
            gpui_platform::application().run(move |cx| {
                let fonts = register_fonts(cx);
                cx.set_global(fonts);
                cx.on_window_closed(|cx, _| {
                    if cx.windows().is_empty() {
                        cx.quit();
                    }
                })
                .detach();
                if let Err(err) = cx
                    .open_window(window_options(&title, "scry.repo", cx), |w, cx| {
                        cx.new(|cx| RepoView::new(atlas, reduced_motion, true, w, cx))
                    })
                {
                    eprintln!("scry: failed to open window: {err}");
                    cx.quit();
                    return;
                }
                cx.activate(true);
            });
        }
        other => {
            let proof = match load_proof(&other) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("scry: {e}");
                    std::process::exit(1);
                }
            };
            let title = format!("Scry · {}", proof.theorem);
            gpui_platform::application().run(move |cx| {
                let fonts = register_fonts(cx);
                cx.set_global(fonts);
                cx.on_window_closed(|cx, _| {
                    if cx.windows().is_empty() {
                        cx.quit();
                    }
                })
                .detach();
                if let Err(err) = cx
                    .open_window(window_options(&title, "scry.lean", cx), |w, cx| {
                        cx.new(|cx| ScryView::new(proof, reduced_motion, true, w, cx))
                    })
                {
                    eprintln!("scry: failed to open window: {err}");
                    cx.quit();
                    return;
                }
                cx.activate(true);
            });
        }
    }
}

#[cfg(test)]
mod tests;
