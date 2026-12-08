use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use serde_json::Value;
use yaml_rust2::{Yaml, YamlLoader};

fn has_extension(path: &str, wanted: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case(wanted))
}

pub const SCHEMA_PATH: &str = "spec/schemas/core.schema.json";

pub fn load_schema(root: &Path) -> Result<Value, String> {
    let text = fs::read_to_string(root.join(SCHEMA_PATH))
        .map_err(|error| format!("{SCHEMA_PATH}: {error}"))?;
    serde_json::from_str(&text).map_err(|error| format!("{SCHEMA_PATH}: {error}"))
}

pub fn definition_validator(
    schema: &Value,
    definition: &str,
) -> Result<jsonschema::Validator, String> {
    let mut wrapper = schema.clone();
    if let Value::Object(map) = &mut wrapper {
        map.insert(
            "$ref".to_owned(),
            Value::String(format!("#/$defs/{definition}")),
        );
    }
    jsonschema::options()
        .should_validate_formats(true)
        .build(&wrapper)
        .map_err(|error| format!("schema for {definition}: {error}"))
}

struct SpecDocument {
    path: String,
    yaml: Yaml,
}

fn load_documents(root: &Path, files: &[String], problems: &mut Vec<String>) -> Vec<SpecDocument> {
    let mut documents = Vec::new();
    for path in files
        .iter()
        .filter(|path| path.starts_with("spec/") && has_extension(path, "yaml"))
    {
        let text = match fs::read_to_string(root.join(path)) {
            Ok(text) => text,
            Err(error) => {
                problems.push(format!("{path}: {error}"));
                continue;
            }
        };
        match YamlLoader::load_from_str(&text) {
            Ok(mut loaded) if loaded.len() == 1 => documents.push(SpecDocument {
                path: path.clone(),
                yaml: loaded.remove(0),
            }),
            Ok(loaded) => problems.push(format!(
                "{path}: expected one document, found {}",
                loaded.len()
            )),
            Err(error) => problems.push(format!("{path}: {error}")),
        }
    }
    documents
}

fn ids_in(yaml: &Yaml, key: &str) -> Vec<String> {
    yaml[key]
        .as_vec()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item["id"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn collect_strings(yaml: &Yaml, output: &mut Vec<String>) {
    match yaml {
        Yaml::String(text) | Yaml::Real(text) => output.push(text.clone()),
        Yaml::Array(items) => items.iter().for_each(|item| collect_strings(item, output)),
        Yaml::Hash(map) => {
            for (key, value) in map {
                collect_strings(key, output);
                collect_strings(value, output);
            }
        }
        _ => {}
    }
}

fn tokens(text: &str) -> impl Iterator<Item = &str> {
    text.split(|character: char| !(character.is_ascii_alphanumeric() || character == '-'))
        .map(|token| token.trim_end_matches('-'))
        .filter(|token| !token.is_empty())
}

fn ends_with_two_digits(token: &str) -> bool {
    token
        .rsplit('-')
        .next()
        .is_some_and(|last| last.len() == 2 && last.bytes().all(|byte| byte.is_ascii_digit()))
}

fn is_upper_identifier(body: &str) -> bool {
    body.bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_uppercase())
        && body
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'-')
}

struct Registry {
    components: BTreeSet<String>,
    detections: BTreeSet<String>,
    scenarios: BTreeSet<String>,
    requirements: BTreeSet<String>,
    features: BTreeSet<String>,
    decisions: BTreeSet<String>,
}

impl Registry {
    fn reference_problem(&self, token: &str) -> Option<String> {
        let defined_or_prefix = |set: &BTreeSet<String>| {
            set.contains(token) || set.iter().any(|id| id.starts_with(&format!("{token}-")))
        };
        let missing = if let Some(body) = token.strip_prefix("C-") {
            is_upper_identifier(body) && !defined_or_prefix(&self.components)
        } else if let Some(body) = token.strip_prefix("D-") {
            is_upper_identifier(body)
                && ends_with_two_digits(token)
                && !self.detections.contains(token)
        } else if let Some(body) = token.strip_prefix("S-") {
            is_upper_identifier(body)
                && ends_with_two_digits(token)
                && !self.scenarios.contains(token)
        } else if token.starts_with("FR-") || token.starts_with("NFR-") {
            ends_with_two_digits(token) && !self.requirements.contains(token)
        } else if let Some(body) = token.strip_prefix("F-") {
            is_upper_identifier(body) && !defined_or_prefix(&self.features)
        } else if let Some(body) = token.strip_prefix("ADR-") {
            body.len() == 4
                && body.bytes().all(|byte| byte.is_ascii_digit())
                && !self.decisions.contains(token)
        } else {
            false
        };
        missing.then(|| format!("undefined reference {token}"))
    }
}

fn requirement_ids(requirements: &Yaml) -> BTreeSet<String> {
    let mut ids: BTreeSet<String> = ids_in(requirements, "non_functional").into_iter().collect();
    if let Some(functional) = requirements["functional"].as_hash() {
        for group in functional.values() {
            ids.extend(
                group
                    .as_vec()
                    .into_iter()
                    .flatten()
                    .filter_map(|item| item["id"].as_str().map(str::to_owned)),
            );
        }
    }
    ids
}

fn find<'a>(documents: &'a [SpecDocument], path: &str) -> Option<&'a Yaml> {
    documents
        .iter()
        .find(|document| document.path == path)
        .map(|document| &document.yaml)
}

fn check_decisions(documents: &[SpecDocument], problems: &mut Vec<String>) -> BTreeSet<String> {
    let mut decisions = BTreeSet::new();
    for document in documents
        .iter()
        .filter(|document| document.path.starts_with("spec/decisions/"))
    {
        for key in ["id", "title", "status", "date"] {
            if document.yaml[key].is_badvalue() {
                problems.push(format!("{}: missing {key}", document.path));
            }
        }
        let id = document.yaml["id"].as_str().unwrap_or_default().to_owned();
        let expected_prefix = format!("spec/decisions/adr-{}-", id.trim_start_matches("ADR-"));
        if !document.path.starts_with(&expected_prefix) {
            problems.push(format!(
                "{}: id {id} does not match file name",
                document.path
            ));
        }
        if !decisions.insert(id.clone()) {
            problems.push(format!("duplicate decision id {id}"));
        }
    }
    decisions
}

fn check_documents(root: &Path, documents: &[SpecDocument], problems: &mut Vec<String>) {
    for document in documents
        .iter()
        .filter(|document| !document.path.starts_with("spec/decisions/"))
    {
        for key in ["id", "version"] {
            if document.yaml[key].is_badvalue() {
                problems.push(format!("{}: missing {key}", document.path));
            }
        }
    }
    if let Some(index) = find(documents, "spec/index.yaml") {
        for entry in index["discovery"]["documents"]
            .as_vec()
            .into_iter()
            .flatten()
        {
            if let Some(path) = entry["path"].as_str()
                && !root.join(path).exists()
            {
                problems.push(format!("spec/index.yaml: missing document {path}"));
            }
        }
    }
}

fn id_set(documents: &[SpecDocument], path: &str, key: &str) -> BTreeSet<String> {
    find(documents, path)
        .map(|yaml| ids_in(yaml, key))
        .unwrap_or_default()
        .into_iter()
        .collect()
}

fn check_references(
    root: &Path,
    documents: &[SpecDocument],
    registry: &Registry,
    problems: &mut Vec<String>,
) {
    for document in documents {
        let mut strings = Vec::new();
        collect_strings(&document.yaml, &mut strings);
        let mut reported = BTreeSet::new();
        for text in &strings {
            for token in tokens(text) {
                if let Some(problem) = registry.reference_problem(token)
                    && reported.insert(problem.clone())
                {
                    problems.push(format!("{}: {problem}", document.path));
                }
            }
            for (offset, _) in text.match_indices("diagrams/") {
                let path: String = text[offset..]
                    .chars()
                    .take_while(|character| {
                        character.is_ascii_alphanumeric()
                            || matches!(character, '/' | '.' | '-' | '_')
                    })
                    .collect();
                if has_extension(&path, "mmd") && !root.join(&path).exists() {
                    problems.push(format!("{}: missing diagram {path}", document.path));
                }
            }
        }
    }
}

pub fn check(root: &Path, files: &[String]) -> Vec<String> {
    let mut problems = Vec::new();
    match load_schema(root) {
        Ok(schema) => {
            if let Err(error) = jsonschema::meta::validate(&schema) {
                problems.push(format!("{SCHEMA_PATH}: not a valid JSON Schema: {error}"));
            }
        }
        Err(error) => problems.push(error),
    }
    let documents = load_documents(root, files, &mut problems);
    let decisions = check_decisions(&documents, &mut problems);
    check_documents(root, &documents, &mut problems);
    let registry = Registry {
        components: id_set(&documents, "spec/architecture.yaml", "components"),
        detections: id_set(&documents, "spec/detections.yaml", "detections"),
        scenarios: id_set(&documents, "spec/lab.yaml", "scenarios"),
        requirements: find(&documents, "spec/requirements.yaml")
            .map(requirement_ids)
            .unwrap_or_default(),
        features: id_set(&documents, "spec/features.yaml", "features"),
        decisions,
    };
    check_references(root, &documents, &registry, &mut problems);
    problems
}

pub fn ontology_problems(root: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    let ontology_text = match fs::read_to_string(root.join("spec/ontology.yaml")) {
        Ok(text) => text,
        Err(error) => return vec![format!("spec/ontology.yaml: {error}")],
    };
    let ontology = match YamlLoader::load_from_str(&ontology_text) {
        Ok(mut loaded) if !loaded.is_empty() => loaded.remove(0),
        Ok(_) => return vec!["spec/ontology.yaml: empty".to_owned()],
        Err(error) => return vec![format!("spec/ontology.yaml: {error}")],
    };
    let mut forbidden: Vec<(String, Vec<String>)> = Vec::new();
    if let Some(terms) = ontology["terms"].as_hash() {
        for (term, definition) in terms {
            for synonym in definition["forbidden_synonyms"]
                .as_vec()
                .into_iter()
                .flatten()
            {
                if let (Some(term), Some(synonym)) = (term.as_str(), synonym.as_str()) {
                    forbidden.push((term.to_owned(), split_words(synonym)));
                }
            }
        }
    }
    let schema = match load_schema(root) {
        Ok(schema) => schema,
        Err(error) => return vec![error],
    };
    let mut names = BTreeSet::new();
    collect_schema_names(&schema, &mut names);
    for name in &names {
        let words = split_words(name);
        for (term, synonym) in &forbidden {
            if words
                .windows(synonym.len())
                .any(|window| window == synonym.as_slice())
            {
                problems.push(format!(
                    "schema name {name} uses forbidden synonym {} of {term}",
                    synonym.join("_")
                ));
            }
        }
        if name.contains(char::is_whitespace) {
            problems.push(format!("schema name {name} contains whitespace"));
        }
    }
    problems
}

fn split_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut previous_lower = false;
    for character in text.chars() {
        if matches!(character, '_' | '-' | ' ' | '.') {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            previous_lower = false;
            continue;
        }
        if character.is_ascii_uppercase() && previous_lower && !current.is_empty() {
            words.push(std::mem::take(&mut current));
        }
        previous_lower = character.is_ascii_lowercase() || character.is_ascii_digit();
        current.push(character.to_ascii_lowercase());
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

fn collect_schema_names(value: &Value, names: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if (key == "properties" || key == "$defs")
                    && let Value::Object(properties) = child
                {
                    names.extend(properties.keys().cloned());
                }
                if key == "enum"
                    && let Value::Array(items) = child
                {
                    names.extend(items.iter().filter_map(Value::as_str).map(str::to_owned));
                }
                collect_schema_names(child, names);
            }
        }
        Value::Array(items) => items
            .iter()
            .for_each(|item| collect_schema_names(item, names)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_snake_and_pascal_case() {
        assert_eq!(split_words("FindingTrigger"), vec!["finding", "trigger"]);
        assert_eq!(split_words("first_seen"), vec!["first", "seen"]);
        assert_eq!(
            split_words("device-under-test"),
            vec!["device", "under", "test"]
        );
    }

    #[test]
    fn tokens_trim_wildcard_suffixes() {
        let found: Vec<&str> = tokens("components: [C-AN-*, C-WIN-IPHLP]").collect();
        assert_eq!(found, vec!["components", "C-AN", "C-WIN-IPHLP"]);
    }
}
