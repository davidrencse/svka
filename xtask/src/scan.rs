use std::fs;
use std::path::Path;

const EXCLUDED_DIRECTORIES: [&str; 3] = ["target", ".git", "evidence"];
const FORBIDDEN_EXTENSIONS: [&str; 6] = ["md", "markdown", "mdx", "rst", "adoc", "txt"];

pub fn repository_files(root: &Path) -> Vec<String> {
    let mut files = Vec::new();
    collect(root, root, &mut files);
    files.sort();
    files
}

fn collect(root: &Path, directory: &Path, files: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            if directory == root && EXCLUDED_DIRECTORIES.contains(&name.as_str()) {
                continue;
            }
            collect(root, &path, files);
        } else if let Ok(relative) = path.strip_prefix(root) {
            files.push(relative.to_string_lossy().replace('\\', "/"));
        }
    }
}

fn extension(path: &str) -> &str {
    let file_name = path.rsplit('/').next().unwrap_or(path);
    file_name
        .rsplit_once('.')
        .map_or("", |(_, extension)| extension)
}

pub fn forbidden_documents(files: &[String]) -> Vec<String> {
    files
        .iter()
        .filter(|path| !path.starts_with("third_party/"))
        .filter(|path| {
            FORBIDDEN_EXTENSIONS.contains(&extension(path).to_ascii_lowercase().as_str())
        })
        .cloned()
        .collect()
}

pub fn comment_violations(root: &Path, files: &[String]) -> Vec<String> {
    let mut violations = Vec::new();
    for path in files {
        let file_name = path.rsplit('/').next().unwrap_or(path);
        let scanner: fn(&str) -> Vec<usize> = match extension(path) {
            "rs" => rust_comment_lines,
            "toml" => toml_comment_lines,
            "yaml" | "yml" => yaml_comment_lines,
            "mmd" => mermaid_comment_lines,
            "ebnf" => ebnf_comment_lines,
            _ if matches!(file_name, ".gitignore" | ".gitattributes") => hash_line_comments,
            _ => continue,
        };
        let Ok(text) = fs::read_to_string(root.join(path)) else {
            violations.push(format!("{path}: unreadable"));
            continue;
        };
        for line in scanner(&text) {
            violations.push(format!("{path}:{line}"));
        }
    }
    violations
}

fn line_of(text: &str, byte_index: usize) -> usize {
    text[..byte_index]
        .bytes()
        .filter(|&byte| byte == b'\n')
        .count()
        + 1
}

fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

pub fn rust_comment_lines(text: &str) -> Vec<usize> {
    let bytes = text.as_bytes();
    let mut lines = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        let previous_is_identifier = index > 0 && is_identifier_byte(bytes[index - 1]);
        if byte == b'/' && matches!(bytes.get(index + 1), Some(b'/' | b'*')) {
            lines.push(line_of(text, index));
            index = skip_to_line_end(bytes, index);
        } else if byte == b'"' {
            index = skip_quoted(bytes, index + 1, b'"');
        } else if (byte == b'r' || (byte == b'b' && bytes.get(index + 1) == Some(&b'r')))
            && !previous_is_identifier
            && raw_string_start(bytes, index).is_some()
        {
            index = raw_string_start(bytes, index).map_or(index + 1, |(start, hashes)| {
                skip_raw_string(bytes, start, hashes)
            });
        } else if byte == b'\'' {
            index = skip_char_literal(bytes, index);
        } else {
            index += 1;
        }
    }
    lines
}

fn skip_to_line_end(bytes: &[u8], mut index: usize) -> usize {
    while index < bytes.len() && bytes[index] != b'\n' {
        index += 1;
    }
    index
}

fn skip_quoted(bytes: &[u8], mut index: usize, quote: u8) -> usize {
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            current if current == quote => return index + 1,
            _ => index += 1,
        }
    }
    index
}

fn raw_string_start(bytes: &[u8], index: usize) -> Option<(usize, usize)> {
    let mut cursor = index + if bytes[index] == b'b' { 2 } else { 1 };
    let mut hashes = 0;
    while bytes.get(cursor) == Some(&b'#') {
        hashes += 1;
        cursor += 1;
    }
    (bytes.get(cursor) == Some(&b'"')).then_some((cursor + 1, hashes))
}

fn skip_raw_string(bytes: &[u8], mut index: usize, hashes: usize) -> usize {
    while index < bytes.len() {
        if bytes[index] == b'"'
            && bytes[index + 1..]
                .iter()
                .take(hashes)
                .filter(|&&b| b == b'#')
                .count()
                == hashes
        {
            return index + 1 + hashes;
        }
        index += 1;
    }
    index
}

fn skip_char_literal(bytes: &[u8], index: usize) -> usize {
    match bytes.get(index + 1) {
        Some(b'\\') => skip_quoted(bytes, index + 1, b'\''),
        Some(_) if bytes.get(index + 2) == Some(&b'\'') => index + 3,
        Some(_) => {
            let width = std::str::from_utf8(&bytes[index + 1..])
                .ok()
                .and_then(|rest| rest.chars().next())
                .map_or(1, char::len_utf8);
            if bytes.get(index + 1 + width) == Some(&b'\'') {
                index + 2 + width
            } else {
                index + 1
            }
        }
        None => index + 1,
    }
}

fn quote_may_open(line: &[u8], position: usize) -> bool {
    line[..position]
        .iter()
        .rev()
        .find(|byte| !byte.is_ascii_whitespace())
        .is_none_or(|byte| matches!(byte, b':' | b'-' | b'[' | b'{' | b',' | b'?' | b'='))
}

fn hash_comment_in_line(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        match quote {
            Some(b'"') if byte == b'\\' => index += 1,
            Some(open) if byte == open => {
                if open == b'\'' && bytes.get(index + 1) == Some(&b'\'') {
                    index += 1;
                } else {
                    quote = None;
                }
            }
            None if (byte == b'"' || byte == b'\'') && quote_may_open(bytes, index) => {
                quote = Some(byte);
            }
            None if byte == b'#' && (index == 0 || bytes[index - 1].is_ascii_whitespace()) => {
                return true;
            }
            _ => {}
        }
        index += 1;
    }
    false
}

fn indentation(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn starts_block_scalar(line: &str) -> bool {
    let trimmed = line.trim_end();
    let indicator = trimmed.trim_end_matches(|character: char| {
        character.is_ascii_digit() || character == '-' || character == '+'
    });
    (indicator.ends_with(": |")
        || indicator.ends_with(": >")
        || indicator.ends_with("- |")
        || indicator.ends_with("- >")
        || indicator == "|"
        || indicator == ">")
        && !hash_comment_in_line(line)
}

pub fn yaml_comment_lines(text: &str) -> Vec<usize> {
    let mut lines = Vec::new();
    let mut block_indent: Option<usize> = None;
    for (number, line) in text.lines().enumerate() {
        if let Some(parent) = block_indent {
            if line.trim().is_empty() || indentation(line) > parent {
                continue;
            }
            block_indent = None;
        }
        if hash_comment_in_line(line) {
            lines.push(number + 1);
        }
        if starts_block_scalar(line) {
            block_indent = Some(indentation(line));
        }
    }
    lines
}

pub fn toml_comment_lines(text: &str) -> Vec<usize> {
    let mut lines = Vec::new();
    let mut in_multiline = false;
    for (number, line) in text.lines().enumerate() {
        let triple_quotes = line.matches("\"\"\"").count() + line.matches("'''").count();
        if in_multiline {
            if triple_quotes % 2 == 1 {
                in_multiline = false;
            }
            continue;
        }
        if triple_quotes % 2 == 1 {
            in_multiline = true;
            continue;
        }
        if hash_comment_in_line(line) {
            lines.push(number + 1);
        }
    }
    lines
}

pub fn mermaid_comment_lines(text: &str) -> Vec<usize> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| line.trim_start().starts_with("%%"))
        .map(|(number, _)| number + 1)
        .collect()
}

pub fn ebnf_comment_lines(text: &str) -> Vec<usize> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| line.contains("(*"))
        .map(|(number, _)| number + 1)
        .collect()
}

pub fn hash_line_comments(text: &str) -> Vec<usize> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| line.trim_start().starts_with('#'))
        .map(|(number, _)| number + 1)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_scanner_flags_comments_but_not_strings_or_lifetimes() {
        let source = "fn a<'b>(x: &'b str) -> char {\n    let url = \"http://x\";\n    let raw = r#\"// not\"#;\n    let c = '/';\n    x.len();\n    '\\''\n}\n// flagged\nlet y = 1; /* flagged */\n";
        assert_eq!(rust_comment_lines(source), vec![8, 9]);
    }

    #[test]
    fn yaml_scanner_respects_quotes_and_block_scalars() {
        let source = "a: \"x # y\"\nb: owner's # flagged\nc: dot://1.1.1.1#name\nd: |\n  # inside block\n  more\ne: 'it''s # fine'\n# flagged\n";
        assert_eq!(yaml_comment_lines(source), vec![2, 8]);
    }

    #[test]
    fn toml_scanner_flags_hash_comments() {
        assert_eq!(
            toml_comment_lines("a = \"#x\"\n# c\nb = 1 # d\n"),
            vec![2, 3]
        );
    }

    #[test]
    fn forbidden_documents_by_extension() {
        let files = vec![
            "a/README.md".to_owned(),
            "spec/x.yaml".to_owned(),
            "notes.TXT".to_owned(),
        ];
        assert_eq!(
            forbidden_documents(&files),
            vec!["a/README.md".to_owned(), "notes.TXT".to_owned()]
        );
    }
}
