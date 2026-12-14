pub mod scanner;

use scanner::{scan_local_directory, LocalScanResult};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use walkdir::WalkDir;

fn resolve_safe_path(root_path: &str, rel_path: &str) -> Result<PathBuf, String> {
    let root = Path::new(root_path)
        .canonicalize()
        .map_err(|e| format!("Invalid root path: {}", e))?;
    let target = root
        .join(rel_path)
        .canonicalize()
        .map_err(|e| format!("Invalid target file: {}", e))?;
    if !target.starts_with(&root) {
        return Err("Path traversal outside project root is blocked.".to_string());
    }
    Ok(target)
}

#[tauri::command]
fn list_project_files(root_path: String) -> Result<Vec<String>, String> {
    let root = Path::new(&root_path);
    if !root.exists() || !root.is_dir() {
        return Err(format!("Project directory not found: {}", root_path));
    }
    let mut files = Vec::new();
    for entry in WalkDir::new(root)
        .max_depth(5)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !matches!(n.as_ref(), ".git" | "node_modules" | "target" | "dist" | "build")
        })
        .flatten()
    {
        if entry.file_type().is_file() {
            if let Ok(rel) = entry.path().strip_prefix(root) {
                files.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
        if files.len() >= 500 {
            break;
        }
    }
    files.sort();
    Ok(files)
}

#[tauri::command]
fn read_project_file(root_path: String, rel_path: String) -> Result<String, String> {
    let target = resolve_safe_path(&root_path, &rel_path)?;
    fs::read_to_string(&target).map_err(|e| format!("Failed to read file: {}", e))
}

#[tauri::command]
fn run_local_scan(root_path: String) -> Result<LocalScanResult, String> {
    scan_local_directory(&root_path)
}

#[tauri::command]
fn apply_approved_patch(
    root_path: String,
    rel_path: String,
    line_number: usize,
    patched_line: String,
) -> Result<bool, String> {
    let target = resolve_safe_path(&root_path, &rel_path)?;
    let content = fs::read_to_string(&target).map_err(|e| format!("Read error: {}", e))?;
    let mut lines: Vec<String> = content.lines().map(|l| l.to_string()).collect();
    if line_number == 0 || line_number > lines.len() {
        return Err("Line number out of bounds; file may have changed.".to_string());
    }
    lines[line_number - 1] = patched_line;
    let mut updated = lines.join("\n");
    if content.ends_with('\n') {
        updated.push('\n');
    }
    fs::write(&target, updated).map_err(|e| format!("Write error: {}", e))?;
    Ok(true)
}

/// Opens an approved http:// or https:// URL in the user's default system browser
/// (used for Sentinel Web dashboard, GitHub OAuth sign-in, and MITRE CWE/NVD references).
#[tauri::command]
fn open_in_browser(url: String) -> Result<(), String> {
    let trimmed = url.trim();
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return Err("Only http:// and https:// URLs may be opened in the browser.".to_string());
    }

    #[cfg(target_os = "macos")]
    let status = Command::new("open").arg(trimmed).status();

    #[cfg(target_os = "windows")]
    let status = Command::new("cmd").args(["/C", "start", "", trimmed]).status();

    #[cfg(all(unix, not(target_os = "macos")))]
    let status = Command::new("xdg-open").arg(trimmed).status();

    match status {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("Browser command exited with status {}", s)),
        Err(e) => Err(format!("Failed to launch browser: {}", e)),
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            list_project_files,
            read_project_file,
            run_local_scan,
            apply_approved_patch,
            open_in_browser
        ])
        .run(tauri::generate_context!())
        .expect("error while running Sentinel Desktop");
}
