//! Classify a tool call for the phone UI: read-only · write · destructive · network (PRODUCT.md F4).

use crate::state::Risk;
use serde_json::Value;

const DESTRUCTIVE: &[&str] = &[
    "rm ", "rm\t", "rmdir", "git reset --hard", "git clean", "git push --force", "git push -f", "drop table", "drop database",
    "truncate ", "mkfs", "dd ", "shred", "chmod -r", "chown -r", ":(){", "kill -9", "pkill", "--force", "sudo ",
];
const NETWORK: &[&str] = &["curl ", "wget ", "ssh ", "scp ", "rsync ", "git push", "git pull", "git fetch", "npm publish", "docker push", "nc "];
const READ_ONLY_BASH: &[&str] = &[
    "ls", "cat ", "head ", "tail ", "grep ", "rg ", "find ", "pwd", "echo ", "git status", "git log", "git diff", "git show", "wc ", "which ",
];

pub fn classify(tool: &str, input: &Value) -> Risk {
    match tool {
        "Read" | "Glob" | "Grep" | "LS" | "NotebookRead" | "TodoWrite" | "AskUserQuestion" | "ExitPlanMode" => Risk::ReadOnly,
        "WebFetch" | "WebSearch" => Risk::Network,
        "Edit" | "MultiEdit" | "Write" | "NotebookEdit" => Risk::Write,
        "Bash" => {
            let cmd = input.get("command").and_then(Value::as_str).unwrap_or("").to_lowercase();
            if DESTRUCTIVE.iter().any(|p| cmd.contains(p)) {
                Risk::Destructive
            } else if NETWORK.iter().any(|p| cmd.contains(p)) {
                Risk::Network
            } else if READ_ONLY_BASH.iter().any(|p| cmd.trim_start().starts_with(p)) && !cmd.contains('>') {
                Risk::ReadOnly
            } else {
                Risk::Write
            }
        }
        t if t.starts_with("mcp__") => Risk::Network,
        _ => Risk::Write,
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn bash_classes() {
        assert_eq!(classify("Bash", &json!({"command": "rm -rf dist && pnpm build"})), Risk::Destructive);
        assert_eq!(classify("Bash", &json!({"command": "git push origin main"})), Risk::Network);
        assert_eq!(classify("Bash", &json!({"command": "git status"})), Risk::ReadOnly);
        assert_eq!(classify("Bash", &json!({"command": "ls > out.txt"})), Risk::Write);
        assert_eq!(classify("Bash", &json!({"command": "pnpm db:migrate"})), Risk::Write);
    }

    #[test]
    fn tools() {
        assert_eq!(classify("Edit", &json!({})), Risk::Write);
        assert_eq!(classify("WebFetch", &json!({})), Risk::Network);
        assert_eq!(summarize("Edit", &json!({"file_path": "src/a.ts"})), "src/a.ts");
    }
}
