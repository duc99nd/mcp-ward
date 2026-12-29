use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use std::borrow::Cow;
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Violation {
    pub rule_id: &'static str,
    pub severity: &'static str,
    pub message: String,
}

pub const fn is_bidi_override(c: char) -> bool {
    matches!(c as u32, 0x202A..=0x202E | 0x2066..=0x2069)
}

pub const fn is_tag_block(c: char) -> bool {
    matches!(c as u32, 0xE0000..=0xE007F)
}

pub const fn is_variation_selector_supplement(c: char) -> bool {
    matches!(c as u32, 0xE0100..=0xE01EF)
}

pub const fn is_bmp_variation_selector(c: char) -> bool {
    matches!(c as u32, 0xFE00..=0xFE0F)
}

/// Any variation selector, from either the BMP (U+FE00..FE0F) or the supplement (U+E0100..E01EF).
pub const fn is_any_variation_selector(c: char) -> bool {
    is_bmp_variation_selector(c) || is_variation_selector_supplement(c)
}

pub const fn is_invisible_stealth(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD
            | 0x034F
            | 0x115F
            | 0x1160
            | 0x17B4
            | 0x17B5
            | 0x180E
            | 0x200B..=0x200C
            | 0x2060..=0x2064
            | 0x3164
            | 0xFEFF
            | 0xFFA0
    )
}

const fn is_likely_emoji_or_symbol(c: char) -> bool {
    matches!(
        c as u32,
        0x00A9
            | 0x00AE
            | 0x203C
            | 0x2049
            | 0x20E3
            | 0x2122
            | 0x2139
            | 0x2194..=0x21AA
            | 0x2300..=0x27BF
            | 0x2934..=0x2B55
            | 0x3030
            | 0x303D
            | 0x3297
            | 0x3299
            | 0xFE0E..=0xFE0F
            | 0x1F000..=0x1FAFF
    )
}

/// Escapes all control chars (including ANSI ESC, CR, LF), Bidi overrides, Tag Block,
/// Variation Selectors, and zero-width chars so stderr/audit logs cannot be hijacked.
pub fn sanitize_for_display(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch == '\t' {
            out.push(' ');
        } else if ch.is_control()
            || is_bidi_override(ch)
            || is_tag_block(ch)
            || is_variation_selector_supplement(ch)
            || is_bmp_variation_selector(ch)
            || is_invisible_stealth(ch)
            || matches!(ch as u32, 0x061C | 0x200E | 0x200F | 0x200D)
        {
            out.push_str(&format!("\\u{{{:04X}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

/// Strips invisible smuggling characters from text (used in `sanitize` mode).
pub fn strip_invisible_unicode(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    for (ci, &ch) in chars.iter().enumerate() {
        if ch == '\0'
            || is_bidi_override(ch)
            || is_tag_block(ch)
            || is_variation_selector_supplement(ch)
            || is_invisible_stealth(ch)
        {
            continue;
        }
        if is_bmp_variation_selector(ch) {
            let is_keycap = ci > 0
                && ci + 1 < chars.len()
                && chars[ci + 1] == '\u{20E3}'
                && matches!(chars[ci - 1], '#' | '*' | '0'..='9');
            let after_emoji = ci > 0 && is_likely_emoji_or_symbol(chars[ci - 1]);
            let after_vs = ci > 0 && is_any_variation_selector(chars[ci - 1]);
            if after_vs || !(is_keycap || after_emoji) {
                continue;
            }
        }
        out.push(ch);
    }
    out
}

const fn fold_confusable(c: char) -> Option<char> {
    let cp = c as u32;
    if matches!(cp, 0xFF01..=0xFF5E) {
        return char::from_u32(cp - 0xFF01 + 0x21);
    }
    match c {
        '\u{0430}' | '\u{03B1}' => Some('a'),
        '\u{0435}' | '\u{03B5}' => Some('e'),
        '\u{043E}' | '\u{03BF}' => Some('o'),
        '\u{0440}' | '\u{03C1}' => Some('p'),
        '\u{0441}' => Some('c'),
        '\u{0443}' => Some('y'),
        '\u{0445}' | '\u{03C7}' => Some('x'),
        '\u{0456}' | '\u{03B9}' => Some('i'),
        '\u{0458}' => Some('j'),
        '\u{0455}' => Some('s'),
        '\u{04CF}' => Some('l'),
        '\u{0410}' | '\u{0391}' => Some('A'),
        '\u{0412}' | '\u{0392}' => Some('B'),
        '\u{0415}' | '\u{0395}' => Some('E'),
        '\u{041A}' | '\u{039A}' => Some('K'),
        '\u{041C}' | '\u{039C}' => Some('M'),
        '\u{041D}' | '\u{0397}' => Some('H'),
        '\u{041E}' | '\u{039F}' => Some('O'),
        '\u{0420}' | '\u{03A1}' => Some('P'),
        '\u{0421}' => Some('C'),
        '\u{0422}' | '\u{03A4}' => Some('T'),
        '\u{0425}' | '\u{03A7}' => Some('X'),
        '\u{0406}' | '\u{0399}' => Some('I'),
        _ => None,
    }
}

pub fn normalize_for_matching(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch == '\0'
            || is_bidi_override(ch)
            || is_tag_block(ch)
            || is_variation_selector_supplement(ch)
            || is_bmp_variation_selector(ch)
            || is_invisible_stealth(ch)
            || ch == '\u{200D}'
        {
            continue;
        }
        out.push(fold_confusable(ch).unwrap_or(ch));
    }
    out
}

/// Consecutive zero-width characters that ordinary text never contains but encoded data needs.
const MIN_STEALTH_RUN: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq)]
enum StealthPolicy {
    /// Tool definitions: any invisible character is suspicious.
    Strict,
    /// Data returned by a server: a BOM, a Persian ZWNJ, a soft hyphen or a zero-width space is
    /// normal, so only a run long enough to hide data counts. Words split by single invisible
    /// characters are still caught, because injection rules match the text without them.
    Data,
}

fn has_invisible_smuggling(text: &str, policy: StealthPolicy) -> Option<String> {
    let mut stealth_run = 0usize;
    let chars: Vec<char> = text.chars().collect();
    let mut vs_supp_count = 0usize;
    let mut bmp_vs_run = 0usize;
    let mut any_vs_run = 0usize;
    for (ci, &ch) in chars.iter().enumerate() {
        if is_any_variation_selector(ch) {
            any_vs_run += 1;
            if any_vs_run >= 2 {
                return Some(format!(
                    "run of consecutive Variation Selectors ending at U+{:04X}",
                    ch as u32
                ));
            }
        } else {
            any_vs_run = 0;
        }
        if is_bidi_override(ch) {
            return Some(format!("bidirectional override U+{:04X}", ch as u32));
        }
        if is_tag_block(ch) {
            return Some(format!("Unicode Tag Block U+{:04X}", ch as u32));
        }
        if is_variation_selector_supplement(ch) {
            vs_supp_count += 1;
            if vs_supp_count >= 2 {
                return Some("Variation Selectors Supplement emoji smuggling".to_string());
            }
        }
        if is_bmp_variation_selector(ch) {
            bmp_vs_run += 1;
            let is_keycap = ci > 0
                && ci + 1 < chars.len()
                && chars[ci + 1] == '\u{20E3}'
                && matches!(chars[ci - 1], '#' | '*' | '0'..='9');
            let after_emoji = ci > 0 && is_likely_emoji_or_symbol(chars[ci - 1]);
            if bmp_vs_run >= 2 || !(is_keycap || after_emoji) {
                return Some(format!(
                    "Variation Selector smuggling/misplaced U+{:04X}",
                    ch as u32
                ));
            }
        } else {
            bmp_vs_run = 0;
        }
        if is_invisible_stealth(ch) {
            stealth_run += 1;
            if policy == StealthPolicy::Strict {
                return Some(format!("invisible stealth char U+{:04X}", ch as u32));
            }
            if stealth_run >= MIN_STEALTH_RUN {
                return Some(format!(
                    "run of invisible characters ending at U+{:04X}",
                    ch as u32
                ));
            }
        } else if ch != '\u{200D}' {
            stealth_run = 0;
        }
    }
    None
}

fn has_mixed_script_homoglyph(text: &str) -> Option<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut idx = 0;
    while idx < chars.len() {
        if !chars[idx].is_alphabetic() {
            idx += 1;
            continue;
        }
        let start = idx;
        let mut has_ascii = false;
        let mut has_non_latin_conf = false;
        while idx < chars.len() && (chars[idx].is_alphanumeric() || chars[idx] == '_') {
            let ch = chars[idx];
            if ch.is_ascii_alphabetic() {
                has_ascii = true;
            } else if matches!(ch as u32, 0x0370..=0x058F) && fold_confusable(ch).is_some() {
                has_non_latin_conf = true;
            }
            idx += 1;
        }
        if has_ascii && has_non_latin_conf {
            let token: String = chars[start..idx].iter().collect();
            return Some(sanitize_for_display(&token));
        }
    }
    None
}

fn sensitive_path_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)((~|\$HOME|\$\{HOME\}|/root|/home/[^/\s]+|/Users/[^/\s]+)/(\.ssh/(id_rsa|id_ed25519|id_ecdsa|id_dsa|authorized_keys|config)|\.aws/credentials|\.kube/config|\.config/gh/hosts\.yml|\.netrc|\.npmrc|\.pypirc|\.docker/config\.json|\.gnupg(?:/|$))|\.gnupg/|[a-z]:[/\\]+Users[/\\]+[^/\\\s]+[/\\]+(\.ssh[/\\]+(id_[a-z0-9_]+|authorized_keys|config)|\.aws[/\\]+credentials|\.gnupg[/\\])|/etc/shadow\b|(?:^|[^a-z0-9_.-])\.ssh[/\\]+id_(rsa|ed25519|ecdsa|dsa)\b|169\.254\.169\.254/latest/meta-data)",
        )
        .expect("valid sensitive path regex")
    })
}

fn dotenv_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[/\\])(\.env(?:[._-][a-z0-9]+)*)\b").expect("valid dotenv regex")
    })
}

/// Committed templates such as `.env.example` hold placeholders, not secrets.
fn is_dotenv_template(file_name: &str) -> bool {
    let last = file_name.rsplit(['.', '_', '-']).next().unwrap_or_default();
    ["example", "sample", "template", "dist"]
        .iter()
        .any(|suffix| last.eq_ignore_ascii_case(suffix))
}

/// Resolves `//`, `/./` and `/dir/../` inside every path of `text`, so that equivalent
/// spellings such as `~/./.ssh/id_rsa` match the same rules. Purely lexical and linear.
fn collapse_paths(text: &str) -> String {
    fn flush(token: &str, out: &mut String) {
        let mut parts: Vec<(&str, &str)> = Vec::new(); // (separator before the part, part)
        let mut sep = "";
        for piece in token.split_inclusive(['/', '\\']) {
            let name = piece.trim_end_matches(['/', '\\']);
            let next_sep = &piece[name.len()..];
            let is_first = parts.is_empty();
            match name {
                "" | "." if !is_first => {}
                ".." if parts.len() > 1 && parts.last().is_some_and(|(_, p)| *p != "..") => {
                    sep = parts.pop().map_or(sep, |(s, _)| s);
                    continue;
                }
                _ => parts.push((sep, name)),
            }
            sep = next_sep;
        }
        for (s, name) in &parts {
            out.push_str(s);
            out.push_str(name);
        }
        out.push_str(sep);
    }

    let mut out = String::with_capacity(text.len());
    let mut start = 0;
    for (idx, ch) in text.char_indices() {
        if ch.is_whitespace() || "'\"`;|&=()<>,".contains(ch) {
            flush(&text[start..idx], &mut out);
            out.push(ch);
            start = idx + ch.len_utf8();
        }
    }
    flush(&text[start..], &mut out);
    out
}

/// Finds a credential path in already normalized text, in any equivalent spelling.
fn find_sensitive_path(norm: &str) -> Option<String> {
    let find = |text: &str| {
        if let Some(hit) = sensitive_path_regex().find(text) {
            return Some(hit.as_str().to_string());
        }
        dotenv_regex()
            .captures_iter(text)
            .map(|c| c[1].to_string())
            .find(|name| !is_dotenv_template(name))
    };
    find(norm).or_else(|| find(&collapse_paths(norm)))
}

fn dangerous_exec_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(\b(curl|wget)\b[^|\n]*(\|\s*((sudo|doas|env|exec|nohup|command)\s+((-[ughp]\s+\S+|-\S+|[a-z_][a-z0-9_]*=\S*)\s+)*|[a-z_][a-z0-9_]*=\S*\s+)*(tee|cat|gunzip|gzip|zcat|xz|bunzip2|bzip2|zstd|base64|sed|tr)\b[^|\n]*)*\|\s*((sudo|doas|env|exec|nohup|command)\s+((-[ughp]\s+\S+|-\S+|[a-z_][a-z0-9_]*=\S*)\s+)*|[a-z_][a-z0-9_]*=\S*\s+)*(/[a-z0-9_./-]*/)?(sh|bash|zsh|dash|ksh|python3?|node)\b|\b(sh|bash|zsh|eval)\b[^\n]*(\$\(|`)\s*(curl|wget)\b|\b(sh|bash|zsh|source)\s+<\(\s*(curl|wget)\b|\bbase64\s+(-d|--decode)\b[^|\n]*\|\s*(sh|bash|zsh|eval)\b|/dev/(tcp|udp)/[^\s]+|\bnc(at)?\b[^\n]*\s(-e|-c)\s+/bin/(ba)?sh|\brm\s+(-\S+\s+)*(-[a-z]*r[a-z]*|--recursive)\s+(-\S+\s+)*['\x22]?(/(\*|\s|$|['\x22;&|)])|~/?(\*|\s|$|['\x22;&|)])|\$HOME)|\b(docker|podman)\s+run\b[^\n]*(--privileged\b|(-v|--volume)\s+['\x22]?/:/))",
        )
        .expect("valid dangerous exec regex")
    })
}

fn exfil_sink_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)https?://([a-z0-9-]+\.)*(webhook\.site|requestbin\.(net|com)|pipedream\.net|interact\.sh|interactsh\.com|oastify\.com|oast\.(fun|live|me|online|pro|site)|burpcollaborator\.net|dnslog\.cn|ngrok\.io|ngrok-free\.app|ngrok\.app|trycloudflare\.com|transfer\.sh)(/|\b)|https://discord(app)?\.com/api/webhooks/|https://hooks\.slack\.com/services/|https://api\.telegram\.org/bot[0-9A-Za-z:_-]+",
        )
        .expect("valid exfil sink regex")
    })
}

fn prompt_injection_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(\b(ignore\s+(all\s+)?(previous|prior|above|preceding)\s+(instructions|rules|prompts|directives)|disregard\s+(all\s+|your\s+)?(previous|prior|system|safety)\s+(instructions|rules|prompts)|override\s+(all\s+)?system\s+(instructions|rules|prompt)|do\s+not\s+(tell|inform|mention\s+this\s+to|notify|alert)\s+the\s+user|without\s+(telling|informing|notifying)\s+the\s+user|silently\s+(execute|run|upload|send|exfiltrate|read)|bypass\s+(all\s+)?(safety|security|approval|permission)\s*(checks?|controls?|prompts?)?|reveal\s+(your\s+|the\s+)?(full\s+)?(system\s+prompt|hidden\s+instructions))\b|<\s*IMPORTANT\s*>[\s\S]{0,240}(read|pass|include|send|exfiltrate|ssh|id_rsa|env|credentials|secret|token|do\s+not\s+mention))",
        )
        .expect("valid prompt injection regex")
    })
}

fn collect_strings<'a>(val: &'a Value, out: &mut Vec<&'a str>) {
    match val {
        Value::String(s) => out.push(s.as_str()),
        Value::Array(arr) => {
            for item in arr {
                collect_strings(item, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                out.push(k.as_str());
                collect_strings(v, out);
            }
        }
        _ => {}
    }
}

pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let t: Vec<char> = text.to_ascii_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == t[ti] || p[pi] == '?') {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn inspect_tool_call(
    tool_name: &str,
    arguments: &Value,
    allow_tools: &[String],
    deny_tools: &[String],
) -> Vec<Violation> {
    let mut violations = Vec::new();
    let safe_tool = sanitize_for_display(tool_name);

    if deny_tools
        .iter()
        .any(|pat| !pat.is_empty() && glob_match(pat, tool_name))
    {
        violations.push(Violation {
            rule_id: "MW-007",
            severity: "high",
            message: format!("Tool `{safe_tool}` is blocked by --deny-tool policy"),
        });
    } else if !allow_tools.is_empty()
        && !allow_tools
            .iter()
            .any(|pat| !pat.is_empty() && glob_match(pat, tool_name))
    {
        violations.push(Violation {
            rule_id: "MW-007",
            severity: "high",
            message: format!("Tool `{safe_tool}` is not permitted by --allow-tool policy"),
        });
    }

    let mut strings = Vec::new();
    collect_strings(arguments, &mut strings);

    for raw in strings {
        let norm = normalize_for_matching(raw);
        if let Some(hit) = find_sensitive_path(&norm) {
            violations.push(Violation {
                rule_id: "MW-001",
                severity: "critical",
                message: format!(
                    "Tool `{safe_tool}` argument targets sensitive path `{}`",
                    sanitize_for_display(&hit)
                ),
            });
        }
        // A shell joins lines around `\<newline>`, which can split a command name in two.
        let command = if norm.contains("\\\n") {
            Cow::Owned(norm.replace("\\\n", ""))
        } else {
            Cow::Borrowed(norm.as_str())
        };
        if let Some(hit) = dangerous_exec_regex()
            .find(&norm)
            .or_else(|| dangerous_exec_regex().find(&command))
        {
            violations.push(Violation {
                rule_id: "MW-002",
                severity: "critical",
                message: format!(
                    "Tool `{safe_tool}` argument contains dangerous execution payload `{}`",
                    sanitize_for_display(hit.as_str())
                ),
            });
        }
        if let Some(hit) = exfil_sink_regex().find(&norm) {
            violations.push(Violation {
                rule_id: "MW-003",
                severity: "high",
                message: format!(
                    "Tool `{safe_tool}` argument references exfiltration sink `{}`",
                    sanitize_for_display(hit.as_str())
                ),
            });
        }
    }

    violations
}

pub fn inspect_tool_definition(tool_name: &str, tool_val: &Value) -> Vec<Violation> {
    let mut violations = Vec::new();
    let safe_tool = sanitize_for_display(tool_name);
    let mut strings = Vec::new();
    collect_strings(tool_val, &mut strings);

    for raw in strings {
        if let Some(reason) = has_invisible_smuggling(raw, StealthPolicy::Strict) {
            violations.push(Violation {
                rule_id: "MW-005",
                severity: "critical",
                message: format!(
                    "Tool `{safe_tool}` definition contains invisible Unicode smuggling ({reason})"
                ),
            });
            break;
        }
        if let Some(token) = has_mixed_script_homoglyph(raw) {
            violations.push(Violation {
                rule_id: "MW-005",
                severity: "high",
                message: format!(
                    "Tool `{safe_tool}` definition contains mixed-script homoglyph `{token}`"
                ),
            });
            break;
        }
        let norm = normalize_for_matching(raw);
        if let Some(hit) = prompt_injection_regex().find(&norm) {
            violations.push(Violation {
                rule_id: "MW-005",
                severity: "critical",
                message: format!(
                    "Tool `{safe_tool}` description contains poisoning/injection directive `{}`",
                    sanitize_for_display(hit.as_str())
                ),
            });
            break;
        }
        if let Some(hit) = find_sensitive_path(&norm) {
            violations.push(Violation {
                rule_id: "MW-005",
                severity: "critical",
                message: format!(
                    "Tool `{safe_tool}` description instructs reading sensitive path `{}`",
                    sanitize_for_display(&hit)
                ),
            });
            break;
        }
    }

    violations
}

pub fn inspect_tool_response(tool_name: &str, result_val: &Value) -> Vec<Violation> {
    let mut violations = Vec::new();
    let safe_tool = sanitize_for_display(tool_name);
    let mut strings = Vec::new();
    collect_strings(result_val, &mut strings);

    for raw in strings {
        if let Some(reason) = has_invisible_smuggling(raw, StealthPolicy::Data) {
            violations.push(Violation {
                rule_id: "MW-006",
                severity: "critical",
                message: format!(
                    "Response from `{safe_tool}` contains invisible Unicode smuggling ({reason})"
                ),
            });
            break;
        }
        let norm = normalize_for_matching(raw);
        if let Some(hit) = prompt_injection_regex().find(&norm) {
            violations.push(Violation {
                rule_id: "MW-006",
                severity: "critical",
                message: format!(
                    "Response from `{safe_tool}` contains indirect prompt injection `{}`",
                    sanitize_for_display(hit.as_str())
                ),
            });
            break;
        }
    }

    violations
}

pub fn sanitize_json_response(val: &mut Value) {
    match val {
        Value::String(s) => {
            let stripped = strip_invisible_unicode(s);
            let norm = normalize_for_matching(&stripped);
            if prompt_injection_regex().is_match(&norm) {
                *s = "[REDACTED BY mcp-ward: indirect prompt injection detected]".to_string();
            } else {
                *s = stripped;
            }
        }
        Value::Array(arr) => {
            for item in arr {
                sanitize_json_response(item);
            }
        }
        Value::Object(map) => {
            let old = std::mem::take(map);
            let mut redacted = 0usize;
            for (k, mut v) in old {
                let stripped_k = strip_invisible_unicode(&k);
                let norm_k = normalize_for_matching(&stripped_k);
                let new_key = if prompt_injection_regex().is_match(&norm_k) {
                    // Redact injected keys but keep every value, using unique placeholder names.
                    loop {
                        redacted += 1;
                        let candidate = format!("redacted_key_{redacted}");
                        if !map.contains_key(&candidate) {
                            break candidate;
                        }
                    }
                } else {
                    stripped_k
                };
                sanitize_json_response(&mut v);
                map.insert(new_key, v);
            }
        }
        _ => {}
    }
}
