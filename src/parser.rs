#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Rt,
    Antt,
    BuildBazel,
}

impl FileKind {
    pub fn from_path(path: &std::path::Path) -> Option<Self> {
        let name = path.file_name()?.to_str()?;
        if name == "BUILD" || name == "BUILD.bazel" {
            return Some(FileKind::BuildBazel);
        }
        match path.extension().and_then(|e| e.to_str()) {
            Some("rt") => Some(FileKind::Rt),
            Some("antt") => Some(FileKind::Antt),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClauseKind {
    Requires,
    Ensures,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clause {
    pub kind: ClauseKind,
    pub text: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionContract {
    pub name: String,
    pub is_pub: bool,
    pub is_unsafe: bool,
    pub line: usize,
    pub signature: String,
    pub params: Vec<String>,
    pub return_type: Option<String>,
    pub requires: Vec<Clause>,
    pub ensures: Vec<Clause>,
    pub body_start: usize,
    pub body_end: usize,
    pub attributes: Vec<String>,
    pub module_depth: usize,
    pub asserts: Vec<(usize, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BazelTarget {
    pub rule: String,
    pub name: Option<String>,
    pub proved: Option<bool>,
    pub line: usize,
    pub raw_block: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    Code,
    Comment,
    StringLit,
    CharOrLifetime,
}

#[derive(Debug, Clone)]
pub struct SourceSpan {
    pub start: usize,
    pub end: usize,
    pub kind: TokenKind,
}

/// Scans `.rt` source into non-overlapping spans while distinguishing Rust lifetimes
/// like `'r` from raw string literals like `r"..."`.
pub fn lex_rt_spans(src: &str) -> Vec<SourceSpan> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut spans = Vec::new();
    let mut i = 0usize;
    let mut code_start = 0usize;

    let flush_code = |spans: &mut Vec<SourceSpan>, start: usize, end: usize| {
        if start < end {
            spans.push(SourceSpan {
                start,
                end,
                kind: TokenKind::Code,
            });
        }
    };

    while i < len {
        // Line comment
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            flush_code(&mut spans, code_start, i);
            let start = i;
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            spans.push(SourceSpan {
                start,
                end: i,
                kind: TokenKind::Comment,
            });
            code_start = i;
            continue;
        }

        // Nested block comment
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            flush_code(&mut spans, code_start, i);
            let start = i;
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            spans.push(SourceSpan {
                start,
                end: i,
                kind: TokenKind::Comment,
            });
            code_start = i;
            continue;
        }

        // Raw string literal: r"...", r#"..."#, br"..." (only if not preceded by ident char or `'`)
        if is_raw_string_start(bytes, i) {
            flush_code(&mut spans, code_start, i);
            let start = i;
            if bytes[i] == b'b' {
                i += 1;
            }
            i += 1; // skip 'r'
            let mut hashes = 0usize;
            while i < len && bytes[i] == b'#' {
                hashes += 1;
                i += 1;
            }
            if i < len && bytes[i] == b'"' {
                i += 1;
                while i < len {
                    if bytes[i] == b'"' {
                        let mut matched = 0usize;
                        while matched < hashes
                            && i + 1 + matched < len
                            && bytes[i + 1 + matched] == b'#'
                        {
                            matched += 1;
                        }
                        if matched == hashes {
                            i += 1 + hashes;
                            break;
                        }
                    }
                    i += 1;
                }
                spans.push(SourceSpan {
                    start,
                    end: i,
                    kind: TokenKind::StringLit,
                });
                code_start = i;
                continue;
            }
        }

        // Normal string literal
        if bytes[i] == b'"' {
            flush_code(&mut spans, code_start, i);
            let start = i;
            i += 1;
            while i < len {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(len);
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            spans.push(SourceSpan {
                start,
                end: i,
                kind: TokenKind::StringLit,
            });
            code_start = i;
            continue;
        }

        // Char literal vs lifetime (e.g. 'r"\" must lex 'r as lifetime, leaving " as a normal string)
        if bytes[i] == b'\'' {
            if let Some(char_end) = try_consume_char_literal(bytes, i) {
                flush_code(&mut spans, code_start, i);
                spans.push(SourceSpan {
                    start: i,
                    end: char_end,
                    kind: TokenKind::CharOrLifetime,
                });
                i = char_end;
                code_start = i;
                continue;
            }
            // Lifetime token: 'ident
            if i + 1 < len && is_ident_start_byte(bytes[i + 1]) {
                flush_code(&mut spans, code_start, i);
                let start = i;
                i += 2;
                while i < len && is_ident_cont_byte(bytes[i]) {
                    i += 1;
                }
                spans.push(SourceSpan {
                    start,
                    end: i,
                    kind: TokenKind::CharOrLifetime,
                });
                code_start = i;
                continue;
            }
        }

        // Advance cleanly along UTF-8 char boundary
        let step = src[i..].chars().next().map_or(1, char::len_utf8);
        i += step;
    }

    flush_code(&mut spans, code_start, len);
    spans
}

fn is_raw_string_start(bytes: &[u8], i: usize) -> bool {
    let prev = if i > 0 { Some(bytes[i - 1]) } else { None };
    if matches!(prev, Some(b'\'') | Some(b'_')) || prev.is_some_and(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    let mut pos = i;
    if bytes[pos] == b'b' {
        pos += 1;
    }
    if pos >= bytes.len() || bytes[pos] != b'r' {
        return false;
    }
    pos += 1;
    while pos < bytes.len() && bytes[pos] == b'#' {
        pos += 1;
    }
    pos < bytes.len() && bytes[pos] == b'"'
}

fn try_consume_char_literal(bytes: &[u8], start: usize) -> Option<usize> {
    if start + 2 >= bytes.len() {
        return None;
    }
    if bytes[start + 1] == b'\\' {
        let mut p = start + 2;
        if p >= bytes.len() {
            return None;
        }
        if bytes[p] == b'x' {
            p += 3;
        } else if bytes[p] == b'u' && p + 1 < bytes.len() && bytes[p + 1] == b'{' {
            p += 2;
            while p < bytes.len() && bytes[p] != b'}' {
                p += 1;
            }
            p += 1;
        } else {
            p += 1;
        }
        if p < bytes.len() && bytes[p] == b'\'' {
            return Some(p + 1);
        }
        return None;
    }
    // Single UTF-8 scalar value followed by closing quote
    let slice = std::str::from_utf8(&bytes[start + 1..]).ok()?;
    let ch = slice.chars().next()?;
    let end = start + 1 + ch.len_utf8();
    if end < bytes.len() && bytes[end] == b'\'' {
        Some(end + 1)
    } else {
        None
    }
}

fn is_ident_start_byte(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_cont_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Replaces comments and string literals with ASCII spaces (preserving newlines and byte offsets).
pub fn mask_rt_non_code(src: &str) -> String {
    let mut out = src.as_bytes().to_vec();
    for span in lex_rt_spans(src) {
        if span.kind == TokenKind::Comment || span.kind == TokenKind::StringLit {
            for b in &mut out[span.start..span.end] {
                if *b != b'\n' && *b != b'\r' {
                    *b = b' ';
                }
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Replaces invisible bidi/zero-width characters with spaces while keeping byte indices safe
/// only when working with normalized token matching.
pub fn strip_invisible_controls(src: &str) -> String {
    src.chars()
        .map(|c| if is_bidi_or_zero_width(c) { ' ' } else { c })
        .collect()
}

pub fn is_bidi_or_zero_width(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200B}'..='\u{200F}'
            | '\u{061C}'
            | '\u{2060}'
    )
}

pub fn line_number_at(src: &str, byte_offset: usize) -> usize {
    let end = byte_offset.min(src.len());
    src.as_bytes()[..end]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
        + 1
}

pub fn line_text(src: &str, line_1_based: usize) -> String {
    src.lines()
        .nth(line_1_based.saturating_sub(1))
        .unwrap_or("")
        .trim()
        .to_string()
}

pub fn mask_antt_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = bytes.to_vec();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            while i < bytes.len() && bytes[i] != b'\n' {
                if out[i] != b'\r' {
                    out[i] = b' ';
                }
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'{' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            out[i] = b' ';
            out[i + 1] = b' ';
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'{' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
                    out[i] = b' ';
                    out[i + 1] = b' ';
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'}' {
                    out[i] = b' ';
                    out[i + 1] = b' ';
                    depth -= 1;
                    i += 2;
                } else {
                    if out[i] != b'\n' && out[i] != b'\r' {
                        out[i] = b' ';
                    }
                    i += 1;
                }
            }
            continue;
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn mask_bazel_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = bytes.to_vec();
    let mut i = 0usize;
    let mut in_quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_quote = Some(b);
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                if out[i] != b'\r' {
                    out[i] = b' ';
                }
                i += 1;
            }
            continue;
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn find_matching(text: &str, open_idx: usize, open_ch: char, close_ch: char) -> Option<usize> {
    let mut depth = 0usize;
    for (rel, ch) in text[open_idx..].char_indices() {
        if ch == open_ch {
            depth += 1;
        } else if ch == close_ch {
            depth -= 1;
            if depth == 0 {
                return Some(open_idx + rel);
            }
        }
    }
    None
}

fn skip_ws(text: &str, mut idx: usize) -> usize {
    while idx < text.len() {
        let ch = text[idx..].chars().next().unwrap_or(' ');
        if ch.is_whitespace() {
            idx += ch.len_utf8();
        } else {
            break;
        }
    }
    idx
}

fn parse_word(text: &str, start: usize) -> Option<(String, usize)> {
    let mut idx = start;
    let first = text[idx..].chars().next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    idx += first.len_utf8();
    while idx < text.len() {
        let ch = text[idx..].chars().next()?;
        if ch.is_ascii_alphanumeric() || ch == '_' {
            idx += ch.len_utf8();
        } else {
            break;
        }
    }
    Some((text[start..idx].to_string(), idx))
}

/// Parses functions and their `requires`/`ensures` contract clauses from a `.rt` file.
pub fn parse_rt_functions(src: &str) -> Vec<FunctionContract> {
    let normalized = strip_invisible_controls(src);
    let masked = mask_rt_non_code(&normalized);
    let mut funcs = Vec::new();
    let mut attrs: Vec<String> = Vec::new();
    let mut mod_stack: Vec<usize> = Vec::new();
    let mut brace_depth = 0usize;
    let mut pending_mod = false;
    let mut i = 0usize;

    while i < masked.len() {
        let ch = masked[i..].chars().next().unwrap_or(' ');
        if ch == '#'
            && masked[i..].starts_with("#[")
            && let Some(close) = find_matching(&masked, i + 1, '[', ']')
        {
            attrs.push(normalized[i..=close].to_string());
            i = close + 1;
            continue;
        }
        if ch == '{' {
            brace_depth += 1;
            if pending_mod {
                mod_stack.push(brace_depth);
                pending_mod = false;
            }
            i += 1;
            continue;
        }
        if ch == '}' {
            if mod_stack.last().copied() == Some(brace_depth) {
                mod_stack.pop();
            }
            brace_depth = brace_depth.saturating_sub(1);
            attrs.clear();
            i += 1;
            continue;
        }
        if ch == ';' {
            pending_mod = false;
            attrs.clear();
            i += 1;
            continue;
        }

        if (ch.is_ascii_alphabetic() || ch == '_')
            && let Some((word, after_word)) = parse_word(&masked, i)
        {
            if word == "mod" {
                pending_mod = true;
                i = after_word;
                continue;
            }
            if word == "fn" {
                let prev_slice = masked[..i].trim_end();
                let is_unsafe = prev_slice
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .next_back()
                    == Some("unsafe");
                let before_unsafe = if is_unsafe {
                    prev_slice
                        .strip_suffix("unsafe")
                        .unwrap_or(prev_slice)
                        .trim_end()
                } else {
                    prev_slice
                };
                let is_pub = before_unsafe.ends_with("pub")
                    || before_unsafe.ends_with("pub(crate)")
                    || before_unsafe
                        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                        .next_back()
                        == Some("pub");

                let name_start = skip_ws(&masked, after_word);
                if let Some((name, after_name)) = parse_word(&masked, name_start) {
                    let mut p = skip_ws(&masked, after_name);
                    // Optional generic parameters <...>
                    if p < masked.len()
                        && masked[p..].starts_with('<')
                        && let Some(gt) = find_matching(&masked, p, '<', '>')
                    {
                        p = skip_ws(&masked, gt + 1);
                    }
                    if p < masked.len()
                        && masked[p..].starts_with('(')
                        && let Some(close_paren) = find_matching(&masked, p, '(', ')')
                    {
                        let params_raw = normalized[p + 1..close_paren].trim();
                        let params = split_top_level(params_raw, ',');
                        let after_params = skip_ws(&masked, close_paren + 1);

                        // Parse optional return type up to `{`, `;`, `where`, `requires`, `ensures`
                        let mut cur = after_params;
                        let mut return_type = None;
                        if masked[cur..].starts_with("->") {
                            let ret_start = skip_ws(&masked, cur + 2);
                            let ret_end = find_return_type_end(&masked, ret_start);
                            let rt = normalized[ret_start..ret_end].trim();
                            if !rt.is_empty() {
                                return_type = Some(rt.to_string());
                            }
                            cur = ret_end;
                        }

                        // Skip optional `where ...` clause before contract clauses or body
                        if masked[cur..].starts_with("where") {
                            cur = skip_where_clause(&masked, cur + 5);
                        }

                        // Parse any requires / ensures clauses in either `{...}` or `(...)` form
                        let mut requires = Vec::new();
                        let mut ensures = Vec::new();
                        loop {
                            cur = skip_ws(&masked, cur);
                            if let Some((kw, after_kw)) = parse_word(&masked, cur)
                                && (kw == "requires" || kw == "ensures")
                            {
                                let mut open_pos = skip_ws(&masked, after_kw);
                                if let Some((_, after_label)) = parse_word(&masked, open_pos) {
                                    let next_pos = skip_ws(&masked, after_label);
                                    if matches!(
                                        masked[next_pos..].chars().next(),
                                        Some('{') | Some('(')
                                    ) {
                                        open_pos = next_pos;
                                    }
                                }
                                if open_pos < masked.len() {
                                    let delim = masked[open_pos..].chars().next();
                                    let matched = match delim {
                                        Some('{') => find_matching(&masked, open_pos, '{', '}'),
                                        Some('(') => find_matching(&masked, open_pos, '(', ')'),
                                        _ => None,
                                    };
                                    if let Some(close_pos) = matched {
                                        let clause_text =
                                            normalized[open_pos + 1..close_pos].trim().to_string();
                                        let line = line_number_at(&normalized, cur);
                                        let kind = if kw == "requires" {
                                            ClauseKind::Requires
                                        } else {
                                            ClauseKind::Ensures
                                        };
                                        let clause = Clause {
                                            kind,
                                            text: clause_text,
                                            line,
                                        };
                                        match kind {
                                            ClauseKind::Requires => requires.push(clause),
                                            ClauseKind::Ensures => ensures.push(clause),
                                        }
                                        cur = close_pos + 1;
                                        continue;
                                    }
                                }
                            }
                            break;
                        }

                        cur = skip_ws(&masked, cur);
                        if cur < masked.len()
                            && masked[cur..].starts_with('{')
                            && let Some(body_end) = find_matching(&masked, cur, '{', '}')
                        {
                            let body_slice = &masked[cur + 1..body_end];
                            let asserts = extract_asserts(&normalized, body_slice, cur + 1);
                            let sig_end = close_paren + 1;
                            let sig_ret_end = if return_type.is_some() {
                                find_return_type_end(&masked, skip_ws(&masked, after_params + 2))
                            } else {
                                sig_end
                            };
                            let signature = normalized[i..sig_ret_end]
                                .split_whitespace()
                                .collect::<Vec<_>>()
                                .join(" ");
                            funcs.push(FunctionContract {
                                name,
                                is_pub,
                                is_unsafe,
                                line: line_number_at(&normalized, i),
                                signature,
                                params,
                                return_type,
                                requires,
                                ensures,
                                body_start: cur + 1,
                                body_end,
                                attributes: std::mem::take(&mut attrs),
                                module_depth: mod_stack.len(),
                                asserts,
                            });
                            i = cur;
                            continue;
                        }
                    }
                }
                attrs.clear();
                i = after_word;
                continue;
            }
            i = after_word;
            continue;
        }
        i += ch.len_utf8();
    }

    funcs
}

fn find_return_type_end(masked: &str, start: usize) -> usize {
    let mut i = start;
    let mut angle = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    while i < masked.len() {
        let ch = masked[i..].chars().next().unwrap_or(' ');
        match ch {
            '<' => angle += 1,
            '>' => angle = angle.saturating_sub(1),
            '(' => paren += 1,
            ')' => paren = paren.saturating_sub(1),
            '[' => bracket += 1,
            ']' => bracket = bracket.saturating_sub(1),
            '{' | ';' if angle == 0 && paren == 0 && bracket == 0 => return i,
            _ if angle == 0
                && paren == 0
                && bracket == 0
                && (ch.is_ascii_alphabetic() || ch == '_') =>
            {
                if let Some((word, _)) = parse_word(masked, i)
                    && matches!(word.as_str(), "requires" | "ensures" | "where")
                {
                    return i;
                }
            }
            _ => {}
        }
        i += ch.len_utf8();
    }
    masked.len()
}

fn skip_where_clause(masked: &str, start: usize) -> usize {
    let mut i = start;
    let mut angle = 0usize;
    let mut paren = 0usize;
    while i < masked.len() {
        let ch = masked[i..].chars().next().unwrap_or(' ');
        match ch {
            '<' => angle += 1,
            '>' => angle = angle.saturating_sub(1),
            '(' => paren += 1,
            ')' => paren = paren.saturating_sub(1),
            '{' | ';' if angle == 0 && paren == 0 => return i,
            _ if angle == 0 && paren == 0 && (ch.is_ascii_alphabetic() || ch == '_') => {
                if let Some((word, _)) = parse_word(masked, i)
                    && (word == "requires" || word == "ensures")
                {
                    return i;
                }
            }
            _ => {}
        }
        i += ch.len_utf8();
    }
    masked.len()
}

fn split_top_level(input: &str, sep: char) -> Vec<String> {
    if input.trim().is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut angle = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    for (idx, ch) in input.char_indices() {
        match ch {
            '<' => angle += 1,
            '>' => angle = angle.saturating_sub(1),
            '(' => paren += 1,
            ')' => paren = paren.saturating_sub(1),
            '[' => bracket += 1,
            ']' => bracket = bracket.saturating_sub(1),
            c if c == sep && angle == 0 && paren == 0 && bracket == 0 => {
                let item = input[start..idx].trim();
                if !item.is_empty() {
                    out.push(item.split_whitespace().collect::<Vec<_>>().join(" "));
                }
                start = idx + c.len_utf8();
            }
            _ => {}
        }
    }
    let last = input[start..].trim();
    if !last.is_empty() {
        out.push(last.split_whitespace().collect::<Vec<_>>().join(" "));
    }
    out
}

fn extract_asserts(
    normalized: &str,
    body_masked: &str,
    body_offset: usize,
) -> Vec<(usize, String)> {
    let mut asserts = Vec::new();
    let mut i = 0usize;
    while i < body_masked.len() {
        let ch = body_masked[i..].chars().next().unwrap_or(' ');
        if (ch.is_ascii_alphabetic() || ch == '_')
            && let Some((word, after)) = parse_word(body_masked, i)
        {
            if (word == "assert" || word == "debug_assert") && body_masked[after..].starts_with('!')
            {
                let prev_ok = i == 0
                    || !body_masked[..i]
                        .chars()
                        .next_back()
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
                if prev_ok {
                    let open = skip_ws(body_masked, after + 1);
                    if body_masked[open..].starts_with('(')
                        && let Some(close) = find_matching(body_masked, open, '(', ')')
                    {
                        let abs_start = body_offset + i;
                        let expr = normalized[body_offset + open + 1..body_offset + close]
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" ");
                        asserts.push((line_number_at(normalized, abs_start), expr));
                        i = close + 1;
                        continue;
                    }
                }
            }
            i = after;
            continue;
        }
        i += ch.len_utf8();
    }
    asserts
}

/// Parses rule blocks in `BUILD` / `BUILD.bazel`.
pub fn parse_bazel_targets(src: &str) -> Vec<BazelTarget> {
    let masked = mask_bazel_comments(src);
    let mut targets = Vec::new();
    let mut i = 0usize;
    while i < masked.len() {
        let ch = masked[i..].chars().next().unwrap_or(' ');
        if (ch.is_ascii_alphabetic() || ch == '_')
            && let Some((word, after)) = parse_word(&masked, i)
        {
            let open = skip_ws(&masked, after);
            let prev_ok = i == 0
                || !masked[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
            if prev_ok
                && open < masked.len()
                && masked[open..].starts_with('(')
                && word != "load"
                && let Some(close) = find_matching(&masked, open, '(', ')')
            {
                let raw_block = src[i..=close].to_string();
                let name = extract_bazel_string_attr(&masked[open + 1..close], "name");
                let proved = extract_bazel_bool_attr(&masked[open + 1..close], "proved");
                targets.push(BazelTarget {
                    rule: word,
                    name,
                    proved,
                    line: line_number_at(src, i),
                    raw_block,
                });
                i = close + 1;
                continue;
            }
            i = after;
            continue;
        }
        i += ch.len_utf8();
    }
    targets
}

fn extract_bazel_string_attr(block: &str, key: &str) -> Option<String> {
    for line in block.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(key) {
            let rest = rest.trim_start();
            if let Some(val) = rest.strip_prefix('=') {
                let val = val.trim().trim_end_matches(',');
                if (val.starts_with('"') && val.ends_with('"'))
                    || (val.starts_with('\'') && val.ends_with('\''))
                {
                    return Some(val[1..val.len() - 1].to_string());
                }
            }
        }
    }
    None
}

fn extract_bazel_bool_attr(block: &str, key: &str) -> Option<bool> {
    for line in block.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(key) {
            let rest = rest.trim_start();
            if let Some(val) = rest.strip_prefix('=') {
                let val = val.trim().trim_end_matches(',');
                if val.eq_ignore_ascii_case("false") {
                    return Some(false);
                }
                if val.eq_ignore_ascii_case("true") {
                    return Some(true);
                }
            }
        }
    }
    None
}

pub fn param_name(param: &str) -> Option<String> {
    let lhs = param.split(':').next()?.trim();
    let lhs = lhs.strip_prefix("mut ").unwrap_or(lhs).trim();
    let lhs = lhs.strip_prefix("ref ").unwrap_or(lhs).trim();
    if lhs.is_empty() || lhs == "self" || lhs == "&self" || lhs == "&mut self" {
        return None;
    }
    let name: String = lhs
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() { None } else { Some(name) }
}
