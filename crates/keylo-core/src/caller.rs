//! Who called Keylo: the chain of programs that started the process asking (nearest first), with
//! each one's executable path, and the AI agent among them, if a known one is there.
//!
//! Every entry in the activity log records it. The OS supplies the chain: a program can't hand
//! Keylo a made-up one. But it is a strong hint, not proof. A program running as you can rename
//! itself, run from a renamed copy, or start itself from somewhere else, and the chain then shows
//! what it chose.
//!
//! Only names and paths are kept. A command line is read only for an interpreter (node, python, bun,
//! deno), and then only the script it runs is kept ("…/@anthropic-ai/claude-code/cli.js"), never the
//! arguments after it, which could hold anything.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::platform::AncestorProcess;

/// How many programs an entry records, nearest first.
pub const MAX_PROCESSES: usize = 16;
/// How many the older `chain` field keeps ("name(pid)"), as it always has.
pub const MAX_LEGACY_CHAIN: usize = 6;
const MAX_NAME: usize = 128;
const MAX_PATH: usize = 1024;
const MAX_SCRIPT: usize = 512;
const MAX_AGENT: usize = 64;

/// One program in the chain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    /// Its executable's file name ("claude.exe", "node").
    pub name: String,
    pub pid: u32,
    /// Its executable's full path, when the OS would say (not for a process that ended, or one
    /// running as another user).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// For an interpreter (node, python…): the script it runs, without its arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
}

impl ProcessInfo {
    pub fn from_ancestor(a: &AncestorProcess) -> Self {
        ProcessInfo {
            name: clip(&a.executable_name, MAX_NAME),
            pid: a.process_id,
            path: a.path.as_deref().filter(|p| !p.is_empty()).map(|p| clip(p, MAX_PATH)),
            script: a.script.as_deref().filter(|s| !s.is_empty()).map(|s| clip(s, MAX_SCRIPT)),
        }
    }

    /// "claude.exe(49908)", as the `chain` field has it.
    pub fn legacy(&self) -> String {
        format!("{}({})", self.name, self.pid)
    }
}

/// `text` cut to at most `max` bytes, on a character boundary, without control characters.
fn clip(text: &str, max: usize) -> String {
    let clean: String = text.chars().map(|c| if c.is_control() { '\u{fffd}' } else { c }).collect();
    if clean.len() <= max {
        return clean;
    }
    let mut end = max;
    while !clean.is_char_boundary(end) {
        end -= 1;
    }
    clean[..end].to_string()
}

/// The programs as an entry records them: at most [`MAX_PROCESSES`], each field bounded.
pub fn bounded(ancestors: &[AncestorProcess]) -> Vec<ProcessInfo> {
    ancestors.iter().take(MAX_PROCESSES).map(ProcessInfo::from_ancestor).collect()
}

/// The older `chain` field: the nearest [`MAX_LEGACY_CHAIN`] as "name(pid)".
pub fn legacy_chain(processes: &[ProcessInfo]) -> Vec<String> {
    processes.iter().take(MAX_LEGACY_CHAIN).map(ProcessInfo::legacy).collect()
}

// ---------------------------------------------------------------------------- interpreters

fn lower_path(text: &str) -> String {
    text.replace('\\', "/").to_lowercase()
}

/// A path's file name, lowercased, without `.exe` (or a script extension).
fn stem(path: &str) -> String {
    let lower = lower_path(path);
    let file = lower.rsplit('/').next().unwrap_or(&lower).to_string();
    for ext in [".exe", ".cmd", ".js", ".mjs", ".cjs", ".py", ".ts"] {
        if let Some(s) = file.strip_suffix(ext) {
            return s.to_string();
        }
    }
    file
}

/// Whether a program runs scripts (so its own name doesn't say what it is): node, bun, deno,
/// python. By file name or path.
pub fn is_interpreter(program: &str) -> bool {
    let s = stem(program);
    matches!(s.as_str(), "node" | "nodejs" | "bun" | "deno" | "py" | "pyw")
        || (s.starts_with("python") && s[6..].chars().all(|c| c.is_ascii_digit() || c == '.' || c == 'w'))
}

/// Options of node, python, bun and deno that take a separate value (`-r module`).
const OPTIONS_WITH_VALUE: &[&str] = &[
    "-r", "--require", "--import", "--loader", "--experimental-loader", "--title", "-C", "--conditions", "--inspect-port", "--env-file",
    "--max-old-space-size", "--stack-size", "-W", "-X", "--config",
];
/// Options that run code given on the command line: there's no script to name.
const INLINE_CODE: &[&str] = &["-e", "--eval", "-p", "--print"];

/// The script an interpreter runs, from its command line (the program first): the first argument
/// that isn't an option ("/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"), or for
/// `python -m module`, the module. Nothing after it is looked at. None for inline code (`node -e`,
/// `python -c`) or no script.
pub fn script_of(args: &[String]) -> Option<String> {
    let program = args.first()?;
    let python = stem(program).starts_with("py");
    let mut rest = args.iter().skip(1).peekable();
    // `deno run x.ts`, `bun run x.js`: the script follows the subcommand.
    if matches!(stem(program).as_str(), "deno" | "bun") && rest.peek().is_some_and(|a| a.as_str() == "run" || a.as_str() == "x") {
        rest.next();
    }
    while let Some(arg) = rest.next() {
        let a = arg.as_str();
        if python && a == "-m" {
            return rest.next().map(|m| clip(m, MAX_SCRIPT));
        }
        if (python && a == "-c") || (!python && INLINE_CODE.contains(&a)) {
            return None;
        }
        if a == "--" {
            return rest.next().map(|s| clip(s, MAX_SCRIPT));
        }
        if a.starts_with('-') {
            if OPTIONS_WITH_VALUE.contains(&a) {
                rest.next();
            }
            continue;
        }
        return Some(clip(a, MAX_SCRIPT));
    }
    None
}

// ---------------------------------------------------------------------------- agents

/// A known AI agent or AI editor, and how to spot it in a chain.
struct Known {
    name: &'static str,
    /// Program names (file stems, lowercase). A trailing `*` matches the start ("codex-x86_64…").
    programs: &'static [&'static str],
    /// Text in a lowercase, forward-slash path (the program's own, or an interpreter's script).
    paths: &'static [&'static str],
    /// An editor or chat app rather than an agent of its own: a coding agent closer in the chain
    /// wins over it (Claude Code in VS Code's terminal is Claude Code).
    app: bool,
}

/// The agents the sandbox knows ([`crate::gate::AGENT_PROGRAMS`], the AppContainer list) and the
/// apps that connect to Keylo's MCP server ([`crate::mcp_clients`]).
const KNOWN: &[Known] = &[
    // Claude's desktop app shares Claude Code's program name; it lives in its own folder.
    Known { name: "Claude Desktop", programs: &[], paths: &["/anthropicclaude/", "/claude.app/"], app: true },
    Known {
        name: "Claude Code",
        programs: &["claude"],
        paths: &["@anthropic-ai/claude-code", "/claude-code/", "/.local/share/claude/versions/", "/.claude/local/"],
        app: false,
    },
    Known { name: "Codex", programs: &["codex", "codex-*"], paths: &["@openai/codex"], app: false },
    Known { name: "Gemini CLI", programs: &["gemini"], paths: &["@google/gemini-cli", "/gemini-cli/"], app: false },
    Known { name: "Cursor Agent", programs: &["cursor-agent"], paths: &["/cursor-agent/"], app: false },
    Known { name: "GitHub Copilot CLI", programs: &["copilot"], paths: &["@github/copilot"], app: false },
    Known { name: "opencode", programs: &["opencode"], paths: &["opencode-ai", "/opencode/"], app: false },
    Known { name: "Goose", programs: &["goose"], paths: &[], app: false },
    Known { name: "Aider", programs: &["aider"], paths: &["/aider/", "aider-chat"], app: false },
    Known { name: "Crush", programs: &["crush"], paths: &["@charmland/crush"], app: false },
    Known { name: "Amp", programs: &["amp"], paths: &["@sourcegraph/amp"], app: false },
    Known { name: "Qwen Code", programs: &["qwen"], paths: &["@qwen-code/"], app: false },
    Known { name: "Kiro", programs: &["kiro"], paths: &["/kiro.app/", "/programs/kiro/"], app: true },
    Known { name: "Cursor", programs: &["cursor"], paths: &["/cursor.app/", "/programs/cursor/"], app: true },
    Known { name: "Windsurf", programs: &["windsurf"], paths: &["/windsurf.app/", "/programs/windsurf/"], app: true },
    Known { name: "Google Antigravity", programs: &["antigravity"], paths: &["/antigravity.app/", "/programs/antigravity/"], app: true },
    Known {
        name: "VS Code",
        programs: &["code", "code - insiders", "code-insiders"],
        paths: &["/visual studio code.app/", "/microsoft vs code/", "/share/code/", "/visual studio code - insiders.app/"],
        app: true,
    },
    Known { name: "Zed", programs: &["zed"], paths: &["/zed.app/"], app: true },
    Known { name: "ChatGPT", programs: &["chatgpt"], paths: &["/chatgpt.app/", "/codex.app/"], app: true },
    Known { name: "LM Studio", programs: &["lm studio"], paths: &["/lm studio.app/", "/programs/lm studio/"], app: true },
];

fn program_matches(stem: &str, programs: &[&str]) -> bool {
    programs.iter().any(|p| match p.strip_suffix('*') {
        Some(prefix) => stem.starts_with(prefix),
        None => stem == *p,
    })
}

/// Which known agent or app one program is, if any.
fn known_of(p: &ProcessInfo) -> Option<&'static Known> {
    let name = stem(&p.name);
    let path = p.path.as_deref().map(lower_path).unwrap_or_default();
    let interpreter = is_interpreter(&p.name) || p.path.as_deref().is_some_and(is_interpreter);
    // The path first: Claude's desktop app and Claude Code are both claude.exe.
    if let Some(k) = KNOWN.iter().find(|k| k.paths.iter().any(|m| path.contains(m))) {
        return Some(k);
    }
    if !interpreter {
        if let Some(k) = KNOWN.iter().find(|k| program_matches(&name, k.programs)) {
            return Some(k);
        }
        // macOS helpers: "Code Helper (Plugin)", "Cursor Helper (Renderer)".
        if let Some(base) = name.split(" helper").next().filter(|b| *b != name) {
            return KNOWN.iter().find(|k| k.app && program_matches(base, k.programs));
        }
        return None;
    }
    // An interpreter is the script it runs: by its package ("@google/gemini-cli"), or its name
    // ("/usr/local/bin/claude", `python -m aider`). Only agents go by a script's name, not editors.
    let script = p.script.as_deref()?;
    let lower = lower_path(script);
    if let Some(k) = KNOWN.iter().find(|k| k.paths.iter().any(|m| lower.contains(m))) {
        return Some(k);
    }
    let s = stem(script);
    KNOWN.iter().find(|k| !k.app && program_matches(&s, k.programs))
}

/// The AI agent in a chain (nearest first): the nearest coding agent, else the nearest AI editor or
/// chat app. None when there's neither.
pub fn agent_of(processes: &[ProcessInfo]) -> Option<&'static str> {
    let found: Vec<&Known> = processes.iter().filter_map(known_of).collect();
    found.iter().find(|k| !k.app).or_else(|| found.first()).map(|k| k.name)
}

// ---------------------------------------------------------------------------- reading entries

/// The programs an entry names, nearest first: its `processes`, or for an entry written before
/// they were recorded, its `chain` ("name(pid)", no paths).
pub fn processes_of(entry: &Value) -> Vec<ProcessInfo> {
    if let Some(list) = entry.get("processes").and_then(Value::as_array).filter(|l| !l.is_empty()) {
        return list
            .iter()
            .take(MAX_PROCESSES)
            .filter_map(|p| {
                let name = p.get("name")?.as_str()?;
                let text = |k: &str, max: usize| p.get(k).and_then(Value::as_str).filter(|s| !s.is_empty()).map(|s| clip(s, max));
                Some(ProcessInfo {
                    name: clip(name, MAX_NAME),
                    pid: p.get("pid").and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()).unwrap_or(0),
                    path: text("path", MAX_PATH),
                    script: text("script", MAX_SCRIPT),
                })
            })
            .collect();
    }
    entry
        .get("chain")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .take(MAX_PROCESSES)
        .map(|c| {
            let (name, pid) = match c.strip_suffix(')').and_then(|s| s.rsplit_once('(')) {
                Some((n, p)) if p.chars().all(|d| d.is_ascii_digit()) && !p.is_empty() => (n, p.parse().unwrap_or(0)),
                _ => (c, 0),
            };
            ProcessInfo { name: clip(name.trim(), MAX_NAME), pid, path: None, script: None }
        })
        .collect()
}

/// The agent an entry names: the one it recorded, else one found in its chain (older entries).
pub fn agent_of_entry(entry: &Value) -> Option<String> {
    if let Some(a) = entry.get("agent").and_then(Value::as_str).filter(|a| !a.trim().is_empty()) {
        return Some(clip(a.trim(), MAX_AGENT));
    }
    agent_of(&processes_of(entry)).map(str::to_string)
}

/// The actor for an entry, in a line: the access key's name (with the agent beside it, when that
/// says more), else the agent, else "You" for your own access, else "A tool".
pub fn actor_of(entry: &Value) -> String {
    let key = entry.get("key").and_then(Value::as_str).map(str::trim).filter(|k| !k.is_empty());
    let via = entry.get("via").and_then(Value::as_str).unwrap_or("");
    let agent = agent_of_entry(entry);
    match (key, agent) {
        (Some(k), Some(a)) if !k.to_lowercase().contains(&a.to_lowercase()) => format!("{k} ({a})"),
        (Some(k), _) => k.to_string(),
        (None, _) if via.starts_with("you") => "You".into(),
        (None, Some(a)) => a,
        (None, None) => "A tool".into(),
    }
}

/// An entry as it goes to your other devices (shared activity): program paths and scripts left out
/// (they can name your user folder); names, process ids and the agent stay.
pub fn for_sharing(entry: &mut Value) {
    if let Some(list) = entry.get_mut("processes").and_then(Value::as_array_mut) {
        for p in list.iter_mut().filter_map(Value::as_object_mut) {
            p.remove("path");
            p.remove("script");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn p(name: &str, path: Option<&str>, script: Option<&str>) -> ProcessInfo {
        ProcessInfo { name: name.into(), pid: 1, path: path.map(Into::into), script: script.map(Into::into) }
    }

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn finds_agents_by_program_name() {
        assert_eq!(agent_of(&[p("python.exe", None, None), p("pwsh.exe", None, None), p("claude.exe", None, None), p("WindowsTerminal.exe", None, None)]), Some("Claude Code"));
        assert_eq!(agent_of(&[p("codex-x86_64-pc-windows-msvc.exe", None, None)]), Some("Codex"));
        assert_eq!(agent_of(&[p("bash", None, None), p("cursor-agent", None, None)]), Some("Cursor Agent"));
        assert_eq!(agent_of(&[p("pwsh.exe", None, None), p("explorer.exe", None, None)]), None);
    }

    #[test]
    fn node_is_named_by_the_script_it_runs() {
        let claude = p("node", Some("/usr/bin/node"), Some("/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"));
        assert_eq!(agent_of(&[p("bash", None, None), claude]), Some("Claude Code"));
        let gemini = p("node.exe", Some(r"C:\Program Files\nodejs\node.exe"), Some(r"C:\Users\me\AppData\Roaming\npm\node_modules\@google\gemini-cli\dist\index.js"));
        assert_eq!(agent_of(&[gemini]), Some("Gemini CLI"));
        // A launcher script by the agent's name.
        assert_eq!(agent_of(&[p("node", None, Some("/opt/homebrew/bin/claude"))]), Some("Claude Code"));
        assert_eq!(agent_of(&[p("python3", None, Some("aider"))]), Some("Aider"));
        // Some other script is no agent, and node alone isn't either.
        assert_eq!(agent_of(&[p("node", None, Some("/home/me/app/server.js"))]), None);
        assert_eq!(agent_of(&[p("node", None, None)]), None);
        // An editor isn't named by a script called "code".
        assert_eq!(agent_of(&[p("node", None, Some("/home/me/code.js"))]), None);
    }

    #[test]
    fn a_coding_agent_wins_over_the_editor_it_runs_in() {
        let chain = [p("bash", None, None), p("claude", None, None), p("Code.exe", None, None)];
        assert_eq!(agent_of(&chain), Some("Claude Code"));
        assert_eq!(agent_of(&[p("zsh", None, None), p("Code Helper (Plugin)", Some("/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)"), None)]), Some("VS Code"));
        assert_eq!(agent_of(&[p("Cursor.exe", None, None)]), Some("Cursor"));
    }

    #[test]
    fn claude_desktop_is_told_from_claude_code_by_its_folder() {
        let desktop = p("claude.exe", Some(r"C:\Users\me\AppData\Local\AnthropicClaude\app-1.0\claude.exe"), None);
        assert_eq!(agent_of(&[desktop]), Some("Claude Desktop"));
        let code = p("claude.exe", Some(r"C:\Users\me\.local\bin\claude.exe"), None);
        assert_eq!(agent_of(&[code]), Some("Claude Code"));
        // Claude Code's native build on Linux runs from a file named by its version.
        assert_eq!(agent_of(&[p("2.1.3", Some("/home/me/.local/share/claude/versions/2.1.3"), None)]), Some("Claude Code"));
    }

    #[test]
    fn every_agent_the_sandbox_knows_is_named() {
        for a in crate::gate::AGENT_PROGRAMS {
            assert!(agent_of(&[p(a, None, None)]).is_some(), "{a}");
        }
        for a in ["claude", "codex", "gemini", "cursor-agent", "copilot", "opencode", "qwen", "amp", "crush", "kiro"] {
            assert!(agent_of(&[p(&format!("{a}.exe"), None, None)]).is_some(), "{a}");
        }
    }

    #[test]
    fn script_is_the_first_argument_that_isnt_an_option() {
        assert_eq!(script_of(&args(&["node", "--no-warnings", "-r", "x", "/a/cli.js", "--api-key", "secret"])).as_deref(), Some("/a/cli.js"));
        assert_eq!(script_of(&args(&["node", "--max-old-space-size=4096", "cli.js"])).as_deref(), Some("cli.js"));
        assert_eq!(script_of(&args(&["node", "-e", "console.log(process.env.TOKEN)"])), None);
        assert_eq!(script_of(&args(&["python3", "-m", "aider", "--openai-api-key", "sk-xyz"])).as_deref(), Some("aider"));
        assert_eq!(script_of(&args(&["python", "-c", "print(1)"])), None);
        assert_eq!(script_of(&args(&["deno", "run", "-A", "main.ts", "x"])).as_deref(), Some("main.ts"));
        assert_eq!(script_of(&args(&["node"])), None);
        assert!(is_interpreter("node.exe") && is_interpreter("/usr/bin/python3.12") && is_interpreter("bun") && !is_interpreter("pythonista"));
    }

    #[test]
    fn records_are_bounded() {
        let long = "x".repeat(5000);
        let many: Vec<AncestorProcess> = (0..40)
            .map(|i| AncestorProcess { process_id: i, executable_name: format!("{long}é"), path: Some(long.clone()), script: Some(long.clone()) })
            .collect();
        let b = bounded(&many);
        assert_eq!(b.len(), MAX_PROCESSES);
        assert!(b.iter().all(|p| p.name.len() <= MAX_NAME && p.path.as_ref().unwrap().len() <= MAX_PATH && p.script.as_ref().unwrap().len() <= MAX_SCRIPT));
        assert_eq!(legacy_chain(&b).len(), MAX_LEGACY_CHAIN);
        // Cut on a character boundary.
        assert_eq!(clip("aé", 2), "a");
        assert_eq!(clip("a\nb", 10), "a\u{fffd}b");
    }

    #[test]
    fn structured_processes_round_trip_and_older_entries_still_read() {
        let procs = vec![p("node", Some("/usr/bin/node"), Some("/x/@anthropic-ai/claude-code/cli.js")), ProcessInfo { name: "bash".into(), pid: 7, path: None, script: None }];
        let v = json!({ "chain": legacy_chain(&procs), "processes": procs, "agent": "Claude Code" });
        assert_eq!(processes_of(&v), procs);
        // No path or script in the JSON when there was none.
        assert_eq!(serde_json::to_value(&procs[1]).unwrap(), json!({ "name": "bash", "pid": 7 }));
        assert_eq!(agent_of_entry(&v).as_deref(), Some("Claude Code"));

        // Written before processes were recorded: the chain's names, and an agent found in them.
        let old = json!({ "via": "access key", "chain": ["python.exe(20456)", "pwsh.exe(15772)", "claude.exe(49908)", "odd name"] });
        let read = processes_of(&old);
        assert_eq!(read[0], ProcessInfo { name: "python.exe".into(), pid: 20456, path: None, script: None });
        assert_eq!(read[3].name, "odd name");
        assert_eq!(agent_of_entry(&old).as_deref(), Some("Claude Code"));
        assert!(processes_of(&json!({})).is_empty());
    }

    #[test]
    fn actor_names_the_key_and_the_agent() {
        let chain = json!(["claude.exe(1)"]);
        assert_eq!(actor_of(&json!({ "key": "ci", "via": "access key", "chain": chain })), "ci (Claude Code)");
        assert_eq!(actor_of(&json!({ "key": "Claude Code", "via": "access key", "chain": chain })), "Claude Code");
        assert_eq!(actor_of(&json!({ "via": "approved for the session", "chain": chain })), "Claude Code");
        assert_eq!(actor_of(&json!({ "via": "you (cli)", "chain": chain })), "You");
        assert_eq!(actor_of(&json!({ "via": "keylo", "chain": ["explorer.exe(4)"] })), "A tool");
    }

    #[test]
    fn shared_entries_leave_paths_out() {
        let mut v = json!({ "processes": [{ "name": "node", "pid": 3, "path": "/home/jane/bin/node", "script": "/home/jane/x.js" }], "agent": "Codex" });
        for_sharing(&mut v);
        assert_eq!(v, json!({ "processes": [{ "name": "node", "pid": 3 }], "agent": "Codex" }));
    }
}
