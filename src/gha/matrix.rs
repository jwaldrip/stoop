use super::expr::{Contexts, Unknowable};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

pub fn legs(strategy: &Value, _cx: &dyn Contexts) -> Result<Vec<Option<Value>>, Unknowable> {
    if strategy.get("matrix").is_some() {
        Err(Unknowable("strategy.matrix is not supported".into()))
    } else if !strategy.is_null() && !strategy.is_object() {
        Err(Unknowable("strategy is not an object".into()))
    } else {
        Ok(vec![None])
    }
}

// Only literal matrices can be enumerated before a runner is allocated. A
// single unresolved expression invalidates the whole inventory.
fn literal(value: &Value) -> bool {
    match value {
        Value::String(s) => !s.contains("${{"),
        Value::Array(a) => a.iter().all(literal),
        Value::Object(o) => o.iter().all(|(k, v)| !k.contains("${{") && literal(v)),
        _ => true,
    }
}

// Actions evaluates JSON numbers as binary64. Integers outside this range
// change value there. Floating-point source spellings have already been parsed
// before we see them, so their exact round trip cannot be established here.
fn validate_identity(value: &Value) -> Result<(), String> {
    match value {
        Value::Number(n) => {
            const MAX: u64 = 9_007_199_254_740_991;
            let safe = n
                .as_i64()
                .map(|v| v.unsigned_abs() <= MAX)
                .or_else(|| n.as_u64().map(|v| v <= MAX))
                .unwrap_or(false);
            if !safe {
                return Err("matrix contains an unsafe or ambiguous JSON number".into());
            }
        }
        Value::Array(values) => {
            for value in values {
                validate_identity(value)?;
            }
        }
        Value::Object(object) => {
            let mut names = std::collections::BTreeMap::new();
            for (name, value) in object {
                register_name(&mut names, name)?;
                validate_identity(value)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn register_name<'a>(
    names: &mut std::collections::BTreeMap<String, &'a str>,
    name: &'a str,
) -> Result<(), String> {
    if !name.is_ascii() {
        return Err("matrix object contains a non-ASCII field name".into());
    }
    let folded = name.to_ascii_lowercase();
    if let Some(previous) = names.insert(folded, name) {
        if previous != name {
            return Err("matrix contains case-ambiguous field names".into());
        }
    }
    Ok(())
}

fn entries<'a>(
    value: Option<&'a Value>,
    label: &str,
) -> Result<Vec<&'a Map<String, Value>>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let array = value
        .as_array()
        .ok_or_else(|| format!("matrix {label} must be an array"))?;
    array
        .iter()
        .map(|v| {
            let object = v
                .as_object()
                .ok_or_else(|| format!("matrix {label} entry must be an object"))?;
            if object.is_empty() {
                return Err(format!("matrix {label} entry is empty"));
            }
            Ok(object)
        })
        .collect()
}

fn contains(original: &Map<String, Value>, pattern: &Map<String, Value>) -> bool {
    pattern.iter().all(|(k, v)| original.get(k) == Some(v))
}

fn preferred_id(leg: &Value) -> Option<&str> {
    let object = leg.as_object()?;
    if object.len() != 1 {
        return None;
    }
    object.get("leg")?.as_object()?.get("id")?.as_str()
}

/// Enumerate the concrete jobs produced by a literal GitHub matrix.
pub(crate) fn expand(matrix: &Value) -> Result<Vec<Value>, String> {
    let object = matrix.as_object().ok_or("matrix must be an object")?;
    if !literal(matrix) {
        return Err("matrix contains an unresolved expression".into());
    }
    validate_identity(matrix)?;
    for name in object.keys() {
        if (name.eq_ignore_ascii_case("include") && name != "include")
            || (name.eq_ignore_ascii_case("exclude") && name != "exclude")
        {
            return Err("matrix contains an ambiguous reserved key".into());
        }
    }
    let includes = entries(object.get("include"), "include")?;
    let excludes = entries(object.get("exclude"), "exclude")?;
    // GitHub expressions treat property names case-insensitively. Compare
    // axis names with every include/exclude field as well as with each other.
    let mut names = std::collections::BTreeMap::new();
    for name in object.keys().filter(|k| *k != "include" && *k != "exclude") {
        register_name(&mut names, name)?;
    }
    for entry in includes.iter().chain(&excludes) {
        for name in entry.keys() {
            register_name(&mut names, name)?;
        }
    }
    let axes: Vec<_> = object
        .iter()
        .filter(|(k, _)| *k != "include" && *k != "exclude")
        .collect();
    if axes.is_empty() && (includes.is_empty() || !excludes.is_empty()) {
        return Err("matrix has no concrete axes or include entries".into());
    }
    let mut originals = vec![Map::new()];
    for (key, value) in &axes {
        if key.is_empty() {
            return Err("matrix axis name is empty".into());
        }
        let values = value
            .as_array()
            .filter(|v| !v.is_empty())
            .ok_or("matrix axis must be a nonempty array")?;
        if originals
            .len()
            .checked_mul(values.len())
            .filter(|n| *n <= 256)
            .is_none()
        {
            return Err("matrix exceeds 256 jobs".into());
        }
        let mut next = Vec::new();
        for original in &originals {
            for value in values {
                let mut leg = original.clone();
                leg.insert((*key).clone(), value.clone());
                next.push(leg);
            }
        }
        originals = next;
    }
    for exclude in &excludes {
        if exclude
            .keys()
            .any(|k| !axes.iter().any(|(axis, _)| *axis == k))
        {
            return Err("matrix exclude names a non-axis key".into());
        }
    }
    originals.retain(|leg| !excludes.iter().any(|exclude| contains(leg, exclude)));
    // Include entries only match the original axes; an entry can overwrite a
    // value contributed by an earlier include, never an original axis value.
    let mut legs = originals.clone();
    if axes.is_empty() {
        originals.clear();
        legs.clear();
    }
    for include in includes {
        let mut matched = false;
        for (original, leg) in originals.iter().zip(legs.iter_mut()) {
            if include
                .iter()
                .all(|(k, v)| original.get(k).is_none_or(|old| old == v))
            {
                leg.extend(include.iter().map(|(k, v)| (k.clone(), v.clone())));
                matched = true;
            }
        }
        if !matched {
            legs.push(include.clone());
        }
        if legs.len() > 256 {
            return Err("matrix exceeds 256 jobs".into());
        }
    }
    if legs.is_empty() {
        return Err("matrix produces no jobs".into());
    }
    let result: Vec<Value> = legs.into_iter().map(Value::Object).collect();
    let mut full = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for leg in &result {
        if !full.insert(leg.to_string()) {
            return Err("duplicate matrix leg".into());
        }
        if let Some(id) = preferred_id(leg) {
            if id.is_empty() || !ids.insert(id) {
                return Err("duplicate or empty matrix leg id".into());
            }
        }
    }
    Ok(result)
}

/// Canonical Action input corresponding to this leg's runtime matrix value.
pub(crate) fn dimension(leg: &Value) -> Result<String, String> {
    validate_identity(leg)?;
    let object = leg
        .as_object()
        .filter(|o| !o.is_empty())
        .ok_or("matrix leg must be a nonempty object")?;
    if !literal(leg) {
        return Err("matrix leg contains an unresolved expression".into());
    }
    let value = if object.len() == 1 {
        if let Some(id) = preferred_id(leg) {
            if id.is_empty() {
                return Err("matrix leg id is empty".into());
            }
            Value::String(id.to_owned())
        } else {
            leg.clone()
        }
    } else {
        leg.clone()
    };
    crate::stepkey::canonical_matrix(&value.to_string())?
        .ok_or_else(|| "matrix dimension is empty".to_owned())
}

fn ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
}

// Parse only direct matrix property/index access, not operators or functions.
fn resolve<'a>(expr: &str, leg: &'a Value) -> Result<&'a Value, String> {
    let s = expr.trim();
    let bytes = s.as_bytes();
    if !s.starts_with("matrix") {
        return Err("unsupported expression".into());
    }
    let mut i = 6;
    let mut value = leg;
    let mut depth = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i == bytes.len() {
            break;
        }
        let key = match bytes[i] {
            b'.' => {
                i += 1;
                let start = i;
                if i >= bytes.len() || !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
                    return Err("invalid matrix property".into());
                }
                while i < bytes.len() && ident(bytes[i]) {
                    i += 1;
                }
                s[start..i].to_owned()
            }
            b'[' => {
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err("invalid matrix index".into());
                }
                let result = if bytes[i] == b'\'' || bytes[i] == b'"' {
                    let quote = bytes[i];
                    i += 1;
                    let mut out = String::new();
                    let mut closed = false;
                    while i < bytes.len() {
                        if bytes[i] == quote {
                            i += 1;
                            if quote == b'\'' && i < bytes.len() && bytes[i] == quote {
                                out.push('\'');
                                i += 1;
                                continue;
                            }
                            closed = true;
                            break;
                        }
                        if bytes[i] == b'\\' {
                            return Err("unsupported matrix index escape".into());
                        }
                        let ch = s[i..].chars().next().ok_or("invalid matrix index")?;
                        out.push(ch);
                        i += ch.len_utf8();
                    }
                    if !closed {
                        return Err("unterminated matrix index".into());
                    }
                    out
                } else {
                    let start = i;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    if start == i {
                        return Err("invalid matrix index".into());
                    }
                    s[start..i].to_owned()
                };
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i >= bytes.len() || bytes[i] != b']' {
                    return Err("invalid matrix index".into());
                }
                i += 1;
                result
            }
            _ => return Err("unsupported matrix expression".into()),
        };
        value = match value {
            Value::Object(o) => o.get(&key),
            Value::Array(a) => key.parse::<usize>().ok().and_then(|n| a.get(n)),
            _ => None,
        }
        .ok_or("missing matrix property")?;
        depth += 1;
    }
    if depth == 0 {
        return Err("matrix expression is not scalar".into());
    }
    Ok(value)
}

/// Interpolate literal strings and direct scalar matrix references only.
pub(crate) fn render(text: &str, leg: &Value) -> Result<String, String> {
    validate_identity(leg)?;
    if !leg.is_object() || !literal(leg) {
        return Err("invalid matrix leg".into());
    }
    let mut rest = text;
    let mut out = String::new();
    while let Some(start) = rest.find("${{") {
        out.push_str(&rest[..start]);
        rest = &rest[start + 3..];
        let end = rest.find("}}").ok_or("unterminated expression")?;
        let scalar = resolve(&rest[..end], leg)?;
        match scalar {
            Value::String(s) if !s.chars().any(char::is_control) && !s.contains("${{") => {
                out.push_str(s)
            }
            Value::Bool(_) | Value::Number(_) => out.push_str(&scalar.to_string()),
            _ => return Err("matrix expression is not a safe scalar".into()),
        }
        rest = &rest[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn axes_excludes_and_includes_follow_original_axis_matching() {
        let matrix = json!({"os":["linux","mac"],"version":[1,2],
            "exclude":[{"os":"mac","version":2}],
            "include":[{"extra":true},{"os":"linux","extra":false},{"os":"windows","version":3}]});
        let legs = expand(&matrix).unwrap();
        assert_eq!(
            legs,
            vec![
                json!({"os":"linux","version":1,"extra":false}),
                json!({"os":"linux","version":2,"extra":false}),
                json!({"os":"mac","version":1,"extra":true}),
                json!({"os":"windows","version":3}),
            ]
        );
    }

    #[test]
    fn include_only_phoneware_ids_are_distinct_and_order_independent() {
        let legs: Vec<Value> = (1..=5)
            .map(|n| json!({"leg":{"id":format!("test-{n}"),"metadata":{"shard":n}}}))
            .collect();
        let mut reverse = legs.clone();
        reverse.reverse();
        let a = expand(&json!({"include":legs.clone()})).unwrap();
        let b = expand(&json!({"include":reverse.clone()})).unwrap();
        assert_eq!(a, legs);
        assert_eq!(b, reverse);
        let dims: BTreeSet<_> = a.iter().map(|v| dimension(v).unwrap()).collect();
        let reverse_dims: BTreeSet<_> = b.iter().map(|v| dimension(v).unwrap()).collect();
        assert_eq!(dims, reverse_dims);
        assert_eq!(dims.len(), 5);
        assert!(dims.contains("\"test-1\""));
    }

    #[test]
    fn supports_mixed_values_and_scalar_paths() {
        let matrix = json!({"item":[{"nested":{"name":"ok"}}, false, 7]});
        let legs = expand(&matrix).unwrap();
        assert_eq!(
            legs,
            vec![
                json!({"item":{"nested":{"name":"ok"}}}),
                json!({"item":false}),
                json!({"item":7}),
            ]
        );
        let reversed = expand(&json!({"item":[7, false, {"nested":{"name":"ok"}}]})).unwrap();
        assert_eq!(reversed, legs.iter().cloned().rev().collect::<Vec<_>>());
        let dimensions = |items: &[Value]| {
            items
                .iter()
                .map(|v| dimension(v).unwrap())
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(dimensions(&legs), dimensions(&reversed));
        assert_eq!(
            render(
                "${{ matrix.item.nested.name }}:${{ matrix['item']['nested'][\"name\"] }}",
                &json!({"item":{"nested":{"name":"ok"}}})
            )
            .unwrap(),
            "ok:ok"
        );
        assert_eq!(
            render("${{ matrix.item }}", &json!({"item":false})).unwrap(),
            "false"
        );
        assert_eq!(
            render("${{ matrix.item }}", &json!({"item":7})).unwrap(),
            "7"
        );
    }

    #[test]
    fn rejects_unsafe_identity_numbers_and_ambiguous_field_names() {
        for number in [
            json!(9_007_199_254_740_992u64),
            json!(-9_007_199_254_740_992i64),
            json!(0.1),
            json!(1.0),
        ] {
            let matrix = json!({"leg":[{"nested":[number.clone()]}]});
            assert!(expand(&matrix).is_err());
            assert!(dimension(&json!({"leg":{"nested":number}})).is_err());
        }
        assert!(
            expand(&json!({"n":[9_007_199_254_740_991u64, -9_007_199_254_740_991i64]})).is_ok()
        );
        for matrix in [
            json!({"Name":[1], "name":[2]}),
            json!({"os":["linux"], "include":[{"OS":"mac"}]}),
            json!({"os":["linux"], "exclude":[{"OS":"linux"}]}),
            json!({"Include":[1]}),
            json!({"leg":[{"Id":1, "id":2}]}),
            json!({"leg":[{"naïve":1}]}),
        ] {
            assert!(expand(&matrix).is_err(), "accepted {matrix}");
        }
        assert!(dimension(&json!({"leg":{"x":1,"X":2}})).is_err());
        assert!(expand(&json!({"item":["café"]})).is_ok());
    }

    #[test]
    fn rejects_ambiguous_and_duplicate_matrices() {
        for bad in [
            json!({}),
            json!({"os":[]}),
            json!({"os":"linux"}),
            json!({"include":[{}]}),
            json!({"os":["${{ inputs.os }}"]}),
            json!({"os":[1,1]}),
            json!({"os":[1],"exclude":[{"other":1}]}),
            json!({"include":[{"leg":{"id":"x","n":1}},{"leg":{"id":"x","n":2}}]}),
        ] {
            assert!(expand(&bad).is_err(), "accepted {bad}");
        }
        assert_eq!(
            expand(&json!({"n":(0..256).collect::<Vec<_>>()}))
                .unwrap()
                .len(),
            256
        );
        assert!(expand(&json!({"n":(0..257).collect::<Vec<_>>()})).is_err());
        let leg = json!({"a":null,"b":{"x":1},"c":"bad\nvalue"});
        for text in [
            "${{ matrix.missing }}",
            "${{ matrix.a }}",
            "${{ matrix.b }}",
            "${{ matrix.c }}",
            "${{ matrix.b.x || 0 }}",
            "${{ inputs.foo }}",
            "${{ matrix.b.x",
        ] {
            assert!(render(text, &leg).is_err(), "accepted {text}");
        }
    }
}
