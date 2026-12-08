//! One-line summaries of a tool call for cards and status lines: the command, the path, or the URL.

use serde_json::Value;

/// One-line summary shown on cards: the command, the path, or the URL.
pub fn summarize(tool: &str, input: &Value) -> String {
    let s = |k: &str| input.get(k).and_then(Value::as_str).map(str::to_string);
    let out = match tool {
        "Bash" => s("command"),
        "Edit" | "MultiEdit" | "Write" | "Read" | "NotebookEdit" => s("file_path").or_else(|| s("notebook_path")),
        "WebFetch" => s("url"),
        "WebSearch" => s("query"),
        "Glob" | "Grep" => s("pattern"),
        "AskUserQuestion" => input.pointer("/questions/0/question").and_then(Value::as_str).map(str::to_string),
        "ExitPlanMode" => s("plan").map(|p| p.lines().find(|l| !l.trim().is_empty()).unwrap_or("Plan").trim_start_matches('#').trim().to_string()),
        _ => None,
    };
    out.unwrap_or_else(|| {
        let raw = input.to_string();
        if raw.len() > 160 { format!("{}…", &raw[..raw.char_indices().nth(157).map(|(i, _)| i).unwrap_or(raw.len())]) } else { raw }
    })
}
