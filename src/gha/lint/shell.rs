use serde_json::Value;

#[derive(Debug)]
pub(super) struct Word {
    pub text: String,
    pub raw: String,
}

/// Accept only independent simple commands whose status bash -e cannot mask.
pub(super) fn words(line: &str) -> Option<Vec<Word>> {
    let bytes = line.as_bytes();
    let mut result = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i == bytes.len() {
            break;
        }
        let start = i;
        let mut text = String::new();
        while i < bytes.len() && !matches!(bytes[i], b' ' | b'\t') {
            match bytes[i] {
                b'\'' => {
                    i += 1;
                    while i < bytes.len() && bytes[i] != b'\'' {
                        if !(b' '..=b'~').contains(&bytes[i]) {
                            return None;
                        }
                        text.push(bytes[i] as char);
                        i += 1;
                    }
                    if i == bytes.len() {
                        return None;
                    }
                    i += 1;
                }
                b'"' => {
                    i += 1;
                    while i < bytes.len() && bytes[i] != b'"' {
                        match bytes[i] {
                            b'$' => {
                                let start = i;
                                i += 1;
                                let braced = bytes.get(i) == Some(&b'{');
                                if braced {
                                    i += 1;
                                }
                                if !bytes
                                    .get(i)
                                    .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
                                {
                                    return None;
                                }
                                i += 1;
                                while bytes
                                    .get(i)
                                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
                                {
                                    i += 1;
                                }
                                if braced {
                                    if bytes.get(i) != Some(&b'}') {
                                        return None;
                                    }
                                    i += 1;
                                }
                                text.push_str(&line[start..i]);
                            }
                            b'\\' | b'`' | 0..=31 | 127..=255 => return None,
                            byte => {
                                text.push(byte as char);
                                i += 1;
                            }
                        }
                    }
                    if i == bytes.len() {
                        return None;
                    }
                    i += 1;
                }
                byte if byte.is_ascii_alphanumeric() || b"_@%+=:,./*?-".contains(&byte) => {
                    text.push(byte as char);
                    i += 1;
                }
                _ => return None,
            }
        }
        result.push(Word {
            text,
            raw: line[start..i].to_string(),
        });
    }
    let first = result.first()?.text.as_str();
    if first.contains('=')
        || first.starts_with('-')
        || matches!(
            first,
            "case"
                | "coproc"
                | "do"
                | "done"
                | "elif"
                | "else"
                | "esac"
                | "fi"
                | "for"
                | "function"
                | "if"
                | "in"
                | "select"
                | "then"
                | "time"
                | "until"
                | "while"
                | "."
                | "alias"
                | "bg"
                | "bind"
                | "break"
                | "builtin"
                | "caller"
                | "cd"
                | "chdir"
                | "command"
                | "compgen"
                | "complete"
                | "compopt"
                | "continue"
                | "declare"
                | "dirs"
                | "disown"
                | "enable"
                | "eval"
                | "exec"
                | "exit"
                | "export"
                | "fc"
                | "fg"
                | "getopts"
                | "hash"
                | "history"
                | "jobs"
                | "kill"
                | "let"
                | "local"
                | "logout"
                | "mapfile"
                | "popd"
                | "printf"
                | "pushd"
                | "read"
                | "readarray"
                | "readonly"
                | "return"
                | "set"
                | "shift"
                | "shopt"
                | "source"
                | "suspend"
                | "trap"
                | "typeset"
                | "ulimit"
                | "umask"
                | "unalias"
                | "unset"
                | "wait"
        )
    {
        return None;
    }
    Some(result)
}

pub(super) fn safe_shell(shell: Option<&Value>, prefixes: &[String], windows: bool) -> bool {
    let Some(shell) = shell else {
        return !windows;
    };
    let Some(shell) = shell.as_str() else {
        return false;
    };
    if shell == "bash" {
        return true;
    }
    let mut parts: Vec<_> = shell.split_whitespace().collect();
    let matching_prefix = prefixes
        .iter()
        .map(|prefix| prefix.split_whitespace().collect::<Vec<_>>())
        .filter(|prefix| parts.starts_with(prefix))
        .max_by_key(Vec::len);
    if let Some(prefix) = matching_prefix {
        parts.drain(..prefix.len());
    }
    if parts.first() != Some(&"bash") || parts.last() != Some(&"{0}") {
        return false;
    }
    let mut errexit = false;
    let mut i = 1;
    while i + 1 < parts.len() {
        let option = parts[i];
        if matches!(option, "--noprofile" | "--norc") {
            i += 1;
            continue;
        }
        let Some(flags) = option.strip_prefix('-') else {
            return false;
        };
        if flags.is_empty()
            || flags.chars().any(|c| !"euxvo".contains(c))
            || flags.matches('o').count() > 1
            || (flags.contains('o') && !flags.ends_with('o'))
        {
            return false;
        }
        errexit |= flags.contains('e');
        if flags.ends_with('o') {
            i += 1;
            if i + 1 >= parts.len()
                || !matches!(parts[i], "errexit" | "nounset" | "pipefail" | "xtrace")
            {
                return false;
            }
            errexit |= parts[i] == "errexit";
        }
        i += 1;
    }
    errexit
}

pub(super) fn safe_env(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::Object(map)) => map.keys().all(|key| {
            !key.contains("${{")
                && !matches!(
                    key.as_str(),
                    "SHELLOPTS" | "BASHOPTS" | "BASH_ENV" | "ENV" | "PS4"
                )
                && !key.starts_with("BASH_FUNC_")
        }),
        _ => false,
    }
}

pub(super) fn literal(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => !s.contains("${{"),
        Some(Value::Array(a)) => a.iter().all(|v| literal(Some(v))),
        Some(Value::Object(m)) => m
            .iter()
            .all(|(k, v)| !k.contains("${{") && literal(Some(v))),
        Some(_) => true,
    }
}
