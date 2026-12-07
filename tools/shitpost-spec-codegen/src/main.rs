//! Generate one Rust library and binary from each Matrix OpenAPI category.

use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, bail, ensure};
use serde::Deserialize;

const HTTP_METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];
const FIRST_SERVICE_PORT: u16 = 18_000;

#[derive(Debug, Deserialize)]
struct OpenApi {
    openapi: String,
    info: Info,
    #[serde(default)]
    servers: Vec<Server>,
    #[serde(default)]
    paths: BTreeMap<String, PathItem>,
}

#[derive(Debug, Deserialize)]
struct Info {
    title: String,
    version: String,
}

#[derive(Debug, Deserialize)]
struct Server {
    #[serde(default)]
    variables: BTreeMap<String, ServerVariable>,
}

#[derive(Debug, Default, Deserialize)]
struct ServerVariable {
    #[serde(default)]
    default: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct PathItem {
    get: Option<Operation>,
    put: Option<Operation>,
    post: Option<Operation>,
    delete: Option<Operation>,
    options: Option<Operation>,
    head: Option<Operation>,
    patch: Option<Operation>,
    trace: Option<Operation>,
}

#[derive(Debug, Deserialize)]
struct Operation {
    #[serde(rename = "operationId")]
    operation_id: String,
    #[serde(default)]
    parameters: Vec<Parameter>,
    #[serde(rename = "requestBody", default)]
    request_body: Option<RequestBody>,
    #[serde(default)]
    security: Option<Vec<AuthAlternative>>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Parameter {
    Definition {
        #[serde(rename = "in")]
        location: String,
        name: String,
        #[serde(default)]
        required: bool,
    },
    Reference {
        #[serde(rename = "$ref")]
        #[allow(dead_code)]
        reference: String,
    },
}

#[derive(Debug, Deserialize)]
struct RequestBody {
    #[serde(default)]
    content: BTreeMap<String, MediaType>,
}

#[derive(Debug, Deserialize)]
struct MediaType {
    #[serde(default)]
    schema: Option<Schema>,
}

#[derive(Debug, Clone, Deserialize)]
struct Schema {
    #[serde(rename = "$ref", default)]
    reference: Option<String>,
    #[serde(default)]
    required: Vec<String>,
}

type AuthAlternative = BTreeMap<String, Vec<String>>;

#[derive(Debug, Clone)]
struct GeneratedOperation {
    id: String,
    method: String,
    spec_path: String,
    playground_path: String,
    route_path: String,
    source_category: &'static str,
    auth_required: bool,
    required_body_fields: Vec<String>,
    required_query_parameters: Vec<String>,
}

#[derive(Debug, Clone)]
enum Triage {
    RequestBody {
        operation_index: usize,
        fields: Vec<String>,
    },
    QueryParameter {
        operation_index: usize,
        name: String,
    },
}

#[derive(Debug, Clone)]
struct GeneratedEndpoint {
    endpoint_name: String,
    method: String,
    route_path: String,
    auth_required: bool,
    operations: Vec<GeneratedOperation>,
    triage: Option<Triage>,
}

#[derive(Debug, Clone)]
struct SourceCategory {
    file_name: String,
    title: String,
    openapi_version: String,
    operations: Vec<GeneratedOperation>,
}

#[derive(Debug)]
struct Category {
    name: String,
    package: String,
    crate_name: String,
    category: &'static str,
    source_categories: Vec<SourceCategory>,
    endpoints: Vec<GeneratedEndpoint>,
    operations: usize,
}

#[derive(Debug, Deserialize)]
struct ServiceGroupsFile {
    groups: BTreeMap<String, ServiceGroup>,
}

#[derive(Debug, Deserialize)]
struct ServiceGroup {
    categories: Vec<String>,
}

struct Arguments {
    spec_dir: PathBuf,
    output_dir: PathBuf,
    groups: Option<PathBuf>,
    realm: String,
    spec_version: String,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> anyhow::Result<()> {
    let arguments = parse_arguments().context("cannot parse command line")?;
    let groups = arguments
        .groups
        .as_ref()
        .map(|path| read_groups(path))
        .transpose()
        .context("cannot read service groups")?;
    let categories = read_categories(&arguments.spec_dir, &arguments.realm, groups.as_ref())?;

    if categories.is_empty() {
        bail!(
            "{} contains no OpenAPI category files",
            arguments.spec_dir.display()
        );
    }

    let realm_dir = arguments.output_dir.join(&arguments.realm);
    let mut existing_files = BTreeMap::new();
    if realm_dir.exists() {
        snapshot(&realm_dir, &mut existing_files)?;
        fs::remove_dir_all(&realm_dir)
            .with_context(|| format!("cannot clear {}", realm_dir.display()))?;
    }
    fs::create_dir_all(&realm_dir)
        .with_context(|| format!("cannot create {}", realm_dir.display()))?;

    for (index, category) in categories.iter().enumerate() {
        generate_category(
            &arguments,
            &realm_dir,
            category,
            FIRST_SERVICE_PORT + index as u16,
            &existing_files,
        )?;
    }
    generate_nginx(&realm_dir, &categories, &existing_files)?;
    format_generated(&realm_dir)?;

    let operations: usize = categories.iter().map(|category| category.operations).sum();
    println!(
        "generated {} {} service categories and {} operations from {}",
        categories.len(),
        arguments.realm,
        operations,
        arguments.spec_dir.display()
    );
    Ok(())
}

/// Extract `// BEGIN HAND <name>` / `// END HAND <name>` (or `#` in nginx)
/// blocks so a rerun keeps hand-written adapters, routes and wiring.
fn hand_blocks(existing: &str) -> anyhow::Result<BTreeMap<String, String>> {
    let mut blocks = BTreeMap::new();
    let mut open: Option<(String, String, String, String)> = None;

    for line in existing.split_inclusive('\n') {
        let content = line.trim_end_matches(['\r', '\n']);
        let trimmed = content.trim_start();
        let (prefix, rest) = if let Some(rest) = trimmed.strip_prefix("// BEGIN HAND ") {
            ("//", rest)
        } else if let Some(rest) = trimmed.strip_prefix("# BEGIN HAND ") {
            ("#", rest)
        } else if let Some((name, begin, prefix, indent)) = open.as_mut() {
            let end = format!("{prefix} END HAND {name}");
            if trimmed == end {
                let mut block = begin.clone();
                block.push_str(line);
                let mut normalized = String::with_capacity(block.len());
                for block_line in block.split_inclusive('\n') {
                    normalized.push_str(
                        block_line
                            .strip_prefix(indent.as_str())
                            .unwrap_or(block_line),
                    );
                }
                ensure!(
                    blocks.insert(name.clone(), normalized).is_none(),
                    "duplicate hand block `{name}`"
                );
                open = None;
            } else {
                begin.push_str(line);
                if !begin.ends_with('\n') {
                    begin.push('\n');
                }
            }
            continue;
        } else {
            continue;
        };

        let name = rest.trim();
        ensure!(!name.is_empty(), "empty hand block name");
        let indent = &content[..content.len() - trimmed.len()];
        let mut begin = line.to_string();
        if !begin.ends_with('\n') {
            begin.push('\n');
        }
        open = Some((
            name.to_string(),
            begin,
            prefix.to_string(),
            indent.to_string(),
        ));
    }

    bail_if_open(open)?;
    Ok(blocks)
}

fn bail_if_open(open: Option<(String, String, String, String)>) -> anyhow::Result<()> {
    if let Some((name, _, _, _)) = open {
        bail!("hand block `{name}` has no end marker");
    }
    Ok(())
}

fn snapshot(directory: &Path, files: &mut BTreeMap<PathBuf, String>) -> anyhow::Result<()> {
    for entry in
        fs::read_dir(directory).with_context(|| format!("cannot list {}", directory.display()))?
    {
        let path = entry?.path();
        if path.is_dir() {
            snapshot(&path, files)?;
        } else if path
            .extension()
            .is_some_and(|extension| matches!(extension.to_str(), Some("rs" | "toml" | "conf")))
        {
            files.insert(
                path.clone(),
                fs::read_to_string(&path)
                    .with_context(|| format!("cannot read {}", path.display()))?,
            );
        }
    }
    Ok(())
}

fn write_generated(
    path: &Path,
    content: &str,
    existing_files: &BTreeMap<PathBuf, String>,
) -> anyhow::Result<()> {
    if let Some(existing) = existing_files.get(path) {
        let blocks = hand_blocks(existing).with_context(|| path.display().to_string())?;
        let mut used = BTreeSet::new();
        let mut preserved = String::with_capacity(content.len());

        for line in content.split_inclusive('\n') {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("@@HAND:")
                && let Some(name) = rest.strip_suffix("@@")
            {
                if let Some(block) = blocks.get(name) {
                    let indent = &line[..line.len() - line.trim_start().len()];
                    for block_line in block.split_inclusive('\n') {
                        if block_line.trim_end().is_empty() {
                            preserved.push('\n');
                        } else {
                            preserved.push_str(indent);
                            preserved.push_str(block_line);
                        }
                    }
                    used.insert(name);
                }
                continue;
            }
            preserved.push_str(line);
        }

        for name in blocks.keys() {
            ensure!(
                used.contains(name.as_str()),
                "{}: hand block `{name}` has no @@HAND:{name}@@ placeholder",
                path.display()
            );
        }
        fs::write(path, preserved).with_context(|| format!("cannot write {}", path.display()))
    } else {
        fs::write(path, content).with_context(|| format!("cannot write {}", path.display()))
    }
}

fn format_generated(directory: &Path) -> anyhow::Result<()> {
    for entry in
        fs::read_dir(directory).with_context(|| format!("cannot list {}", directory.display()))?
    {
        let path = entry?.path();
        if path.is_dir() {
            format_generated(&path)?;
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let status = std::process::Command::new("rustfmt")
                .arg("--edition")
                .arg("2024")
                .arg("--style-edition")
                .arg("2024")
                .arg(&path)
                .status()
                .context("cannot run rustfmt")?;
            ensure!(status.success(), "rustfmt failed for {}", path.display());
        }
    }
    Ok(())
}

fn parse_arguments() -> anyhow::Result<Arguments> {
    let mut spec_dir = None;
    let mut output_dir = None;
    let mut groups = None;
    let mut spec_version = None;
    let mut realm = None;
    let mut arguments = env::args().skip(1);

    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--spec" => spec_dir = Some(next_value(&mut arguments, &argument)?),
            "--output" => output_dir = Some(next_value(&mut arguments, &argument)?),
            "--groups" => groups = Some(next_value(&mut arguments, &argument)?),
            "--spec-version" => spec_version = Some(next_value(&mut arguments, &argument)?),
            "--realm" => realm = Some(next_value(&mut arguments, &argument)?),
            "--help" => {
                println!(
                    "usage: --spec <DIR> --output <DIR> [--groups <FILE>] --realm <REALM> --spec-version <VERSION>"
                );
                std::process::exit(0);
            }
            _ => bail!("unknown argument {argument}"),
        }
    }

    let realm = realm.context("--realm is required")?;
    ensure!(
        !realm.is_empty()
            && realm.chars().all(
                |character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_')
            ),
        "realm must be a directory name"
    );

    Ok(Arguments {
        spec_dir: PathBuf::from(spec_dir.context("--spec is required")?),
        output_dir: PathBuf::from(output_dir.context("--output is required")?),
        groups: groups.map(PathBuf::from),
        realm,
        spec_version: spec_version.context("--spec-version is required")?,
    })
}

fn next_value<T>(arguments: &mut T, name: &str) -> anyhow::Result<String>
where
    T: Iterator<Item = String>,
{
    arguments
        .next()
        .with_context(|| format!("{name} requires a value"))
}

fn read_groups(path: &Path) -> anyhow::Result<BTreeMap<String, ServiceGroup>> {
    let document =
        fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let groups: ServiceGroupsFile =
        toml::from_str(&document).with_context(|| format!("cannot parse {}", path.display()))?;
    ensure!(
        !groups.groups.is_empty(),
        "{} contains no service groups",
        path.display()
    );
    Ok(groups.groups)
}

fn read_categories(
    spec_dir: &Path,
    realm: &str,
    groups: Option<&BTreeMap<String, ServiceGroup>>,
) -> anyhow::Result<Vec<Category>> {
    let mut files = Vec::new();
    for entry in
        fs::read_dir(spec_dir).with_context(|| format!("cannot read {}", spec_dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if path.is_file()
            && path
                .extension()
                .is_some_and(|extension| extension == "yaml")
        {
            files.push(path);
        }
    }
    files.sort();

    let mut source_categories = Vec::new();
    for path in files {
        let document =
            fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))?;
        let openapi: OpenApi = serde_yaml::from_str(&document)
            .with_context(|| format!("cannot parse {}", path.display()))?;
        ensure!(
            openapi.openapi.starts_with("3."),
            "{} is not an OpenAPI 3 document",
            path.display()
        );
        ensure!(
            !openapi.info.title.is_empty(),
            "{} has no info.title",
            path.display()
        );
        ensure!(
            !openapi.info.version.is_empty(),
            "{} has no info.version",
            path.display()
        );

        let base_path = openapi
            .servers
            .first()
            .and_then(|server| server.variables.get("basePath"))
            .and_then(|variable| variable.default.clone())
            .with_context(|| format!("{} has no server basePath default", path.display()))?;
        ensure!(
            base_path.starts_with('/'),
            "{} has an invalid basePath",
            path.display()
        );

        let file_name = path
            .file_stem()
            .and_then(|value| value.to_str())
            .context("category file names must be valid UTF-8")?
            .to_owned();
        let source_category = leak_static(file_name.as_str());

        let mut operations = Vec::new();
        for (spec_path, path_item) in openapi.paths {
            let path_operations = path_item.into_operations();
            ensure!(
                !path_operations.is_empty(),
                "{} has a path without an operation",
                path.display()
            );
            for (method, operation) in path_operations {
                let auth_required = auth_required(operation.security.as_deref());
                let required_body_fields = required_body_fields(&operation, &path)?;
                let required_query_parameters = operation
                    .parameters
                    .iter()
                    .filter_map(|parameter| match parameter {
                        Parameter::Definition {
                            location,
                            name,
                            required,
                        } if location == "query" && *required => Some(name.clone()),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                let operation_id = operation.operation_id;
                ensure!(
                    !operation_id.trim().is_empty(),
                    "{} has an empty operationId",
                    path.display()
                );
                let playground_path = format!("{base_path}{spec_path}");
                let route_path = format!("{base_path}{}", spec_path.trim());
                operations.push(GeneratedOperation {
                    id: operation_id,
                    method: method.to_owned(),
                    spec_path: spec_path.trim().to_owned(),
                    playground_path,
                    route_path,
                    source_category,
                    auth_required,
                    required_body_fields,
                    required_query_parameters,
                });
            }
        }
        ensure!(
            !operations.is_empty(),
            "{} has no operations",
            path.display()
        );

        let mut ids = operations
            .iter()
            .map(|operation| operation.id.as_str())
            .collect::<Vec<_>>();
        ids.sort();
        let duplicate = ids.windows(2).find(|window| window[0] == window[1]);
        ensure!(
            duplicate.is_none(),
            "{} has a duplicate operationId",
            path.display()
        );

        source_categories.push(SourceCategory {
            file_name,
            title: openapi.info.title,
            openapi_version: openapi.info.version,
            operations,
        });
    }

    group_categories(source_categories, groups, realm)
}

fn group_categories(
    source_categories: Vec<SourceCategory>,
    groups: Option<&BTreeMap<String, ServiceGroup>>,
    realm: &str,
) -> anyhow::Result<Vec<Category>> {
    let Some(groups) = groups else {
        return Ok(source_categories
            .into_iter()
            .map(|source| {
                let name = source.file_name.clone();
                category_from_source(source, name, realm)
            })
            .collect());
    };
    let mut unassigned = source_categories
        .into_iter()
        .map(|source| (source.file_name.clone(), source))
        .collect::<BTreeMap<_, _>>();
    let mut categories = Vec::new();

    for (name, group) in groups {
        ensure!(!name.is_empty(), "service groups must have a name");
        ensure!(
            group
                .categories
                .iter()
                .all(|category| !category.trim().is_empty()),
            "service group {name} contains an empty category"
        );

        let mut grouped_sources = Vec::new();
        for category_file in &group.categories {
            let source = unassigned.remove(category_file).with_context(|| {
                format!("service group {name} has unknown category {category_file}")
            })?;
            grouped_sources.push(source);
        }

        let operations = grouped_sources
            .iter()
            .flat_map(|source| source.operations.iter().cloned())
            .collect::<Vec<_>>();
        ensure!(
            !operations.is_empty(),
            "service group {name} has no operations"
        );
        let endpoints = endpoints_from_operations(operations)?;
        let operations = endpoints
            .iter()
            .map(|endpoint| endpoint.operations.len())
            .sum();

        categories.push(Category {
            name: name.clone(),
            package: format!("shitpost-{}-{}", kebab_case(realm), kebab_case(name)),
            crate_name: format!("shitpost-{}-{}", kebab_case(realm), kebab_case(name))
                .replace('-', "_"),
            category: leak_static(name.as_str()),
            source_categories: grouped_sources,
            endpoints,
            operations,
        });
    }

    if let Some(category_file) = unassigned.keys().next() {
        bail!("service groups do not assign category {category_file}");
    }

    let mut route_categories: BTreeMap<String, String> = BTreeMap::new();
    for category in &categories {
        for endpoint in &category.endpoints {
            if let Some(existing) = route_categories.get(&endpoint.route_path) {
                ensure!(
                    existing == &category.name,
                    "route {} is split across service groups {} and {}",
                    endpoint.route_path,
                    existing,
                    category.name
                );
            } else {
                route_categories.insert(endpoint.route_path.clone(), category.name.clone());
            }
        }
    }

    Ok(categories)
}

fn category_from_source(source: SourceCategory, name: String, realm: &str) -> Category {
    let package = format!("shitpost-{}-{}", kebab_case(realm), kebab_case(&name));
    let operations = source.operations.clone();
    let endpoints = endpoints_from_operations(operations).expect("source endpoint construction");
    let operations = endpoints
        .iter()
        .map(|endpoint| endpoint.operations.len())
        .sum();
    Category {
        package: package.clone(),
        crate_name: package.replace('-', "_"),
        category: leak_static(name.as_str()),
        source_categories: vec![source],
        endpoints,
        operations,
        name,
    }
}

fn endpoints_from_operations(
    operations: Vec<GeneratedOperation>,
) -> anyhow::Result<Vec<GeneratedEndpoint>> {
    let mut endpoints: Vec<GeneratedEndpoint> = Vec::new();

    for operation in operations {
        let key = (operation.method.clone(), operation.route_path.clone());
        if let Some(index) = endpoints
            .iter()
            .position(|endpoint| (endpoint.method.clone(), endpoint.route_path.clone()) == key)
        {
            let endpoint = &mut endpoints[index];
            ensure!(
                endpoint.auth_required == operation.auth_required,
                "endpoint {} {} has operations with different authentication requirements",
                operation.method.to_uppercase(),
                operation.route_path
            );
            endpoint.operations.push(operation);
        } else {
            let endpoint_name = endpoint_name(&operation.method, &operation.route_path);
            let auth_required = operation.auth_required;
            let method = operation.method.clone();
            let route_path = operation.route_path.clone();
            endpoints.push(GeneratedEndpoint {
                endpoint_name,
                method,
                route_path,
                auth_required,
                operations: vec![operation],
                triage: None,
            });
        }
    }

    for endpoint in &mut endpoints {
        endpoint.triage = triage_for_operations(&endpoint.operations).with_context(|| {
            format!(
                "cannot build endpoint {} {}",
                endpoint.method.to_uppercase(),
                endpoint.route_path
            )
        })?;
    }

    let mut names = BTreeSet::<(String, String)>::new();
    for endpoint in &endpoints {
        let key = (
            endpoint_version(&endpoint.route_path),
            endpoint.endpoint_name.clone(),
        );
        ensure!(
            names.insert(key.clone()),
            "duplicate generated endpoint name {} in version {}",
            key.1,
            key.0
        );
    }
    Ok(endpoints)
}

fn triage_for_operations(operations: &[GeneratedOperation]) -> anyhow::Result<Option<Triage>> {
    if operations.len() < 2 {
        return Ok(None);
    }
    ensure!(
        operations.len() == 2,
        "merged endpoint has {} operations; triage supports 2",
        operations.len()
    );

    for (index, operation) in operations.iter().enumerate() {
        let fields = operation
            .required_body_fields
            .iter()
            .filter(|field| {
                !operations
                    .iter()
                    .enumerate()
                    .filter(|(other_index, _)| *other_index != index)
                    .any(|(_, other)| other.required_body_fields.contains(field))
            })
            .cloned()
            .collect::<Vec<_>>();
        if !fields.is_empty() {
            return Ok(Some(Triage::RequestBody {
                operation_index: index,
                fields,
            }));
        }
    }

    for (index, operation) in operations.iter().enumerate() {
        let names = operation
            .required_query_parameters
            .iter()
            .filter(|name| {
                !operations
                    .iter()
                    .enumerate()
                    .filter(|(other_index, _)| *other_index != index)
                    .any(|(_, other)| other.required_query_parameters.contains(name))
            })
            .cloned()
            .collect::<Vec<_>>();
        if !names.is_empty() {
            return Ok(Some(Triage::QueryParameter {
                operation_index: index,
                name: names[0].clone(),
            }));
        }
    }

    bail!("merged endpoint has no request discriminator")
}

fn required_body_fields(operation: &Operation, path: &Path) -> anyhow::Result<Vec<String>> {
    let Some(request_body) = &operation.request_body else {
        return Ok(Vec::new());
    };
    let Some(media_type) = request_body.content.get("application/json") else {
        return Ok(Vec::new());
    };
    let Some(schema) = &media_type.schema else {
        return Ok(Vec::new());
    };

    let schema = if let Some(reference) = &schema.reference {
        let reference_path = path
            .parent()
            .map(|parent| parent.join(reference))
            .with_context(|| format!("cannot resolve reference {reference}"))?;
        let document = fs::read_to_string(&reference_path)
            .with_context(|| format!("cannot read {}", reference_path.display()))?;
        serde_yaml::from_str(&document)
            .with_context(|| format!("cannot parse {}", reference_path.display()))?
    } else {
        schema.clone()
    };

    Ok(schema.required)
}

fn is_endpoint_version(segment: &str) -> bool {
    segment.strip_prefix('v').is_some_and(|version| {
        !version.is_empty() && version.bytes().all(|byte| byte.is_ascii_digit())
    })
}

fn endpoint_version(route_path: &str) -> String {
    route_path
        .trim_matches('/')
        .split('/')
        .find(|segment| is_endpoint_version(segment))
        .map(|segment| segment.to_owned())
        .unwrap_or_else(|| "unversioned".to_owned())
}

fn endpoint_name(method: &str, route_path: &str) -> String {
    let mut parts = vec![rust_snake_case(method)];
    for segment in route_path.trim_matches('/').split('/') {
        if is_endpoint_version(segment) {
            continue;
        }

        let value = segment
            .strip_prefix('{')
            .and_then(|value| value.strip_suffix('}'))
            .unwrap_or(segment);
        let value = rust_snake_case(value);
        if !value.is_empty() {
            parts.push(value);
        }
    }
    parts.join("_")
}

impl PathItem {
    fn into_operations(self) -> Vec<(&'static str, Operation)> {
        let mut operations = Vec::new();
        if let Some(operation) = self.get {
            operations.push((HTTP_METHODS[0], operation));
        }
        if let Some(operation) = self.put {
            operations.push((HTTP_METHODS[1], operation));
        }
        if let Some(operation) = self.post {
            operations.push((HTTP_METHODS[2], operation));
        }
        if let Some(operation) = self.delete {
            operations.push((HTTP_METHODS[3], operation));
        }
        if let Some(operation) = self.options {
            operations.push((HTTP_METHODS[4], operation));
        }
        if let Some(operation) = self.head {
            operations.push((HTTP_METHODS[5], operation));
        }
        if let Some(operation) = self.patch {
            operations.push((HTTP_METHODS[6], operation));
        }
        if let Some(operation) = self.trace {
            operations.push((HTTP_METHODS[7], operation));
        }
        operations
    }
}

fn auth_required(security: Option<&[AuthAlternative]>) -> bool {
    let Some(alternatives) = security else {
        return false;
    };
    !alternatives.is_empty()
        && !alternatives
            .iter()
            .any(|alternative| alternative.is_empty())
}

fn generate_category(
    arguments: &Arguments,
    realm_dir: &Path,
    category: &Category,
    port: u16,
    existing_files: &BTreeMap<PathBuf, String>,
) -> anyhow::Result<()> {
    let category_dir = realm_dir.join(&category.name);
    let src_dir = category_dir.join("src");
    fs::create_dir_all(&src_dir).with_context(|| format!("cannot create {}", src_dir.display()))?;

    let cargo = cargo_manifest(arguments, category);
    let library = library_source(category);
    let binary = binary_source(category, port);
    let routes = routes_source(category);
    let endpoints_dir = src_dir.join("endpoints");
    fs::create_dir_all(&endpoints_dir)
        .with_context(|| format!("cannot create {}", endpoints_dir.display()))?;

    let mut version_modules = BTreeMap::<String, String>::new();
    for endpoint in &category.endpoints {
        let endpoint_version = endpoint_version(&endpoint.route_path);
        let modules = version_modules.entry(endpoint_version).or_default();
        let _ = writeln!(modules, "pub mod {};", endpoint.endpoint_name);
    }

    let endpoint_modules = version_modules
        .keys()
        .map(|endpoint_version| format!("pub mod {endpoint_version};\n"))
        .collect::<String>();
    write_generated(
        &endpoints_dir.join("mod.rs"),
        &endpoint_modules,
        existing_files,
    )?;

    for (endpoint_version, endpoint_modules) in version_modules {
        let version_dir = endpoints_dir.join(&endpoint_version);
        fs::create_dir_all(&version_dir)
            .with_context(|| format!("cannot create {}", version_dir.display()))?;
        write_generated(
            &version_dir.join("mod.rs"),
            &endpoint_modules,
            existing_files,
        )?;
    }

    for endpoint in &category.endpoints {
        let endpoint_version = endpoint_version(&endpoint.route_path);
        let endpoint_path = endpoints_dir
            .join(&endpoint_version)
            .join(format!("{}.rs", endpoint.endpoint_name));
        write_generated(&endpoint_path, &endpoint_source(endpoint), existing_files)?;
    }

    write_generated(&category_dir.join("Cargo.toml"), &cargo, existing_files)?;
    write_generated(&src_dir.join("lib.rs"), &library, existing_files)?;
    write_generated(&src_dir.join("routes.rs"), &routes, existing_files)?;
    write_generated(&src_dir.join("main.rs"), &binary, existing_files)?;

    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RouteTarget {
    upstream: String,
}

fn generate_nginx(
    realm_dir: &Path,
    categories: &[Category],
    existing_files: &BTreeMap<PathBuf, String>,
) -> anyhow::Result<()> {
    let mut upstreams = String::new();
    let mut routes: BTreeMap<String, RouteTarget> = BTreeMap::new();

    for (index, category) in categories.iter().enumerate() {
        let port = FIRST_SERVICE_PORT + index as u16;
        let upstream = category.crate_name.clone();
        let upstream_name = upstream.clone();
        let _ = writeln!(upstreams, "upstream {upstream_name} {{");
        let _ = writeln!(upstreams, "    server 127.0.0.1:{port};");
        upstreams.push_str("}\n");

        for endpoint in &category.endpoints {
            let target = RouteTarget {
                upstream: upstream.clone(),
            };
            if let Some(existing) = routes.get(&endpoint.route_path) {
                ensure!(
                    existing == &target,
                    "route {} is split across {} and {}; keep it in one service group",
                    endpoint.route_path,
                    existing.upstream,
                    target.upstream
                );
            } else {
                routes.insert(endpoint.route_path.clone(), target);
            }
        }
    }

    let mut config = String::new();
    let mut server = String::new();
    config.push_str("# Generated by shitpost-spec-codegen.\n\n");
    config.push_str("worker_processes auto;\n\nevents {}\n\nhttp {\n    @@HAND:http@@\n");
    config.push_str(&upstreams);
    config.push_str(
        "server {\n    listen 8080;\n    client_max_body_size 0;\n\n    @@HAND:server@@\n",
    );

    for (route_path, target) in routes {
        let _ = writeln!(
            server,
            "    location ~ ^{}$ {{",
            nginx_regex_path(&route_path)
        );
        let _ = writeln!(server, "        proxy_pass http://{};", target.upstream);
        server.push_str("        proxy_http_version 1.1;\n");
        server.push_str("        proxy_set_header Host $host;\n");
        server.push_str("        proxy_set_header X-Real-IP $remote_addr;\n");
        server.push_str("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n");
        server.push_str("        proxy_set_header X-Forwarded-Proto $scheme;\n");
        server.push_str("        proxy_read_timeout 60s;\n");
        server.push_str("    }\n\n");
    }

    config.push_str(&server);
    // The admin console: static files, outside the API catalog. Kept after the
    // proxied routes so a catalog path can never be shadowed by it. The
    // console embeds no third-party origin, so the CSP can stay closed.
    const UI_HEADERS: &str = concat!(
        "        add_header X-Content-Type-Options nosniff always;\n",
        "        add_header Referrer-Policy same-origin always;\n",
        "        add_header Content-Security-Policy \"default-src 'none'; script-src 'self'; ",
        "style-src 'self'; img-src 'self' data:; connect-src 'self'; ",
        "base-uri 'none'; form-action 'self'\" always;\n",
    );
    // The console index itself embeds the 390 px dev harness in an iframe.
    const UI_HEADERS_FRAME: &str = concat!(
        "        add_header X-Content-Type-Options nosniff always;\n",
        "        add_header Referrer-Policy same-origin always;\n",
        "        add_header Content-Security-Policy \"default-src 'none'; script-src 'self'; ",
        "style-src 'self'; img-src 'self' data:; connect-src 'self'; ",
        "frame-src 'self'; base-uri 'none'; form-action 'self'\" always;\n",
    );
    config.push_str("    location = /ui {\n        return 301 /ui/;\n    }\n\n");
    config.push_str("    location = /ui/index.html {\n        alias /srv/webui/index.html;\n");
    config.push_str(UI_HEADERS);
    config.push_str("        add_header Cache-Control \"no-cache\" always;\n    }\n\n");
    config.push_str("    location ~* ^/ui/(.+\\.(?:js|css))$ {\n        alias /srv/webui/$1;\n");
    config.push_str("        types { application/javascript js; text/css css; }\n");
    config.push_str(UI_HEADERS);
    config.push_str("        expires 1h;\n    }\n\n");
    config.push_str("    @@HAND:locations@@\n");
    config.push_str("    location /_shitpost/ {\n        proxy_pass http://shitpost_client_server_authentication;\n");
    config.push_str("        proxy_http_version 1.1;\n        proxy_set_header Host $host;\n");
    config.push_str("        proxy_set_header X-Real-IP $remote_addr;\n");
    config.push_str("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n");
    config.push_str("        proxy_set_header X-Forwarded-Proto $scheme;\n        proxy_read_timeout 60s;\n    }\n\n");
    // SCIM provisioning lives on the authentication service too (it writes
    // accounts and groups); same proxy shape, a slightly larger body limit.
    config.push_str("    location /scim/ {\n        client_max_body_size 1m;\n        proxy_pass http://shitpost_client_server_authentication;\n");
    config.push_str("        proxy_http_version 1.1;\n        proxy_set_header Host $host;\n");
    config.push_str("        proxy_set_header X-Real-IP $remote_addr;\n");
    config.push_str("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n");
    config.push_str("        proxy_set_header X-Forwarded-Proto $scheme;\n        proxy_read_timeout 60s;\n    }\n\n");
    config.push_str("    location /ui/ {\n        alias /srv/webui/;\n        index index.html;\n");
    config.push_str(UI_HEADERS_FRAME);
    config.push_str("    }\n\n");
    config.push_str("    location / {\n        return 404;\n    }\n}\n}\n");

    let nginx_path = realm_dir.join("nginx.conf");
    write_generated(&nginx_path, &config, existing_files)
}

fn nginx_regex_path(path: &str) -> String {
    let mut result = String::from("/");
    for segment in path.strip_prefix('/').unwrap_or(path).split('/') {
        if segment.starts_with('{') && segment.ends_with('}') {
            result.push_str("[^/]+");
        } else {
            for character in segment.chars() {
                if character.is_ascii_alphanumeric() || matches!(character, '_' | '-') {
                    result.push(character);
                } else {
                    result.push('\\');
                    result.push(character);
                }
            }
        }
        result.push('/');
    }
    if path != "/" {
        result.pop();
    }
    result
}

fn cargo_manifest(arguments: &Arguments, category: &Category) -> String {
    let mut source_metadata = String::new();
    for source in &category.source_categories {
        let _ = write!(
            source_metadata,
            "\n[package.metadata.shitpost.source-categories.\"{}\"]\nopenapi-version = \"{}\"\ntitle = \"{}\"\noperations = {}\n",
            escape_cargo_string(&source.file_name),
            escape_cargo_string(&source.openapi_version),
            escape_cargo_string(&source.title),
            source.operations.len(),
        );
    }

    format!(
        r#"[package]
name = "{}"
version = "{}"
edition.workspace = true
publish.workspace = true

[package.metadata.shitpost]
spec = "{}"
spec-version = "{}"
service = "{}"
operations = {}
endpoints = {}
{}
[dependencies]
anyhow.workspace = true
axum.workspace = true
serde_json.workspace = true
shitpost-core.workspace = true
shitpost-data.workspace = true
shitpost-http.workspace = true
shitpost-server.workspace = true
tokio.workspace = true
@@HAND:dependencies@@

[lints]
workspace = true
"#,
        category.package,
        arguments.spec_version,
        arguments.realm,
        arguments.spec_version,
        category.name,
        category.operations,
        category.endpoints.len(),
        source_metadata,
    )
}

fn binary_source(category: &Category, port: u16) -> String {
    let bind_variable = format!(
        "SHITPOST_{}_BIND",
        category.category.to_uppercase().replace('-', "_")
    );
    let default_bind = format!("127.0.0.1:{port}");
    // The console's admin and SSO-callback routers live outside the catalog
    // (in `shitpost_server::console`) and are merged into the authentication
    // service only.
    let routes = match category.name.as_str() {
        "authentication" => "routes().merge(shitpost_server::console::routes())",
        "directory" | "sync" => "router",
        _ => "routes()",
    };
    format!(
        r#"//! Generated from Matrix OpenAPI service `{}`.

use {}::{{routes, SERVICE}};
use shitpost_core::Config;
use shitpost_server::{{Ctx, OperationServer, ServiceState}};
@@HAND:imports@@

fn main() -> anyhow::Result<()> {{
    tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(16 * 1024 * 1024)
        .enable_all()
        .build()?
        .block_on(run())
}}
@@HAND:helpers@@
@@HAND:helpers2@@

async fn run() -> anyhow::Result<()> {{
    shitpost_http::init_tracing()?;
    let config = Config::from_env("{}", "{}")?;
    let database = shitpost_data::connect_from_env().await?;
    let ctx = Ctx::new(config, database).await?;
    let state = ServiceState::new(SERVICE, ctx);
@@HAND:startup@@
    OperationServer::new(SERVICE)
        .serve(state, {})
        .await
}}
"#,
        category.name, category.crate_name, bind_variable, default_bind, routes,
    )
}

fn library_source(category: &Category) -> String {
    let source_categories = category
        .source_categories
        .iter()
        .map(|source| format!("    \"{}\",\n", escape_rust_string(&source.file_name)))
        .collect::<String>();

    format!(
        r#"//! Generated from Matrix OpenAPI service `{}`.

pub mod endpoints;
mod routes;

pub use routes::routes;

pub const SERVICE: &str = "{}";
pub const SOURCE_CATEGORIES: &[&str] = &[
{}];
"#,
        category.name, category.name, source_categories,
    )
}

fn routes_source(category: &Category) -> String {
    let mut source = format!(
        r#"//! Routes generated from Matrix OpenAPI service `{}`.
@@HAND:docs@@

use axum::{{Router, routing}};
use shitpost_server::ServiceState;
@@HAND:imports@@

use super::endpoints;

pub fn routes() -> Router<ServiceState> {{
    Router::new()
"#,
        category.name,
    );

    let mut method_routes = BTreeMap::<&str, String>::new();
    for endpoint in &category.endpoints {
        let route = method_routes.entry(&endpoint.route_path).or_default();
        if route.is_empty() {
            let _ = write!(
                route,
                "routing::{}(endpoints::{}::{}::handle)",
                endpoint.method,
                endpoint_version(&endpoint.route_path),
                endpoint.endpoint_name,
            );
        } else {
            let _ = write!(
                route,
                ".{}(endpoints::{}::{}::handle)",
                endpoint.method,
                endpoint_version(&endpoint.route_path),
                endpoint.endpoint_name,
            );
        }
    }

    for (route_path, methods) in method_routes {
        let _ = writeln!(
            source,
            "        .route(\"{}\", {})",
            escape_rust_string(route_path),
            methods,
        );
    }

    source.push_str("@@HAND:routes@@\n}\n@@HAND:helpers@@\n");
    source
}

fn playground_url(operation: &GeneratedOperation) -> String {
    let mut anchor = format!("{}-", operation.method);
    for character in operation.playground_path.chars() {
        if matches!(
            character,
            ' ' | '\t' | '\r' | '\n' | '#' | ':' | '?' | '&' | '=' | '{' | '}',
        ) {
            anchor.push('-');
        } else {
            anchor.push(character);
        }
    }

    format!("https://playground.matrix.org/#{anchor}")
}

fn handler_name(operation_id: &str) -> String {
    let mut name = String::from("handle_");
    let mut previous_alphanumeric = false;
    let mut previous_uppercase = false;

    for character in operation_id.chars() {
        if character.is_ascii_uppercase() {
            if previous_alphanumeric && !previous_uppercase {
                name.push('_');
            }
            name.push(character.to_ascii_lowercase());
            previous_alphanumeric = true;
            previous_uppercase = true;
        } else if character.is_ascii_alphanumeric() {
            name.push(character.to_ascii_lowercase());
            previous_alphanumeric = true;
            previous_uppercase = false;
        } else {
            name.push('_');
            previous_alphanumeric = false;
            previous_uppercase = false;
        }
    }

    name
}

fn endpoint_source(endpoint: &GeneratedEndpoint) -> String {
    let has_body_triage = matches!(endpoint.triage, Some(Triage::RequestBody { .. }));
    let body_import = if has_body_triage {
        "    body::{to_bytes, Body},\n"
    } else {
        ""
    };
    let value_import = if has_body_triage {
        "use serde_json::Value;\n"
    } else {
        ""
    };
    let mut source = format!(
        r#"//! Generated from Matrix OpenAPI endpoint `{} {}`.

use std::collections::HashMap;

use axum::{{
{}    extract::{{Path, Request, State}},
    response::Response,
}};
{}use shitpost_server::{{GeneratedEndpoint, ServiceState}};

"#,
        endpoint.method.to_uppercase(),
        endpoint.route_path,
        body_import,
        value_import,
    );

    let _ = write!(
        source,
        "const METHOD: &str = \"{}\";\nconst ROUTE_PATH: &str = \"{}\";\nconst AUTH_REQUIRED: bool = {};\n\n",
        endpoint.method.to_uppercase(),
        escape_rust_string(&endpoint.route_path),
        endpoint.auth_required,
    );

    let playground_links = endpoint
        .operations
        .iter()
        .map(|operation| {
            format!(
                "/// [{}]({})\n",
                escape_rust_string(&operation.id),
                escape_rust_string(&playground_url(operation)),
            )
        })
        .collect::<String>();

    for (index, operation) in endpoint.operations.iter().enumerate() {
        let prefix = format!("OPERATION_{index}");
        let _ = writeln!(
            source,
            "const {}_SOURCE_CATEGORIES: &[&str] = &[\"{}\"];",
            prefix,
            escape_rust_string(operation.source_category),
        );
        let _ = writeln!(
            source,
            "const {}_OPERATION_IDS: &[&str] = &[\"{}\"];",
            prefix,
            escape_rust_string(&operation.id),
        );
        let _ = write!(
            source,
            "const {}_SPEC_PATHS: &[&str] = &[\"{}\"];\n\n",
            prefix,
            escape_rust_string(&operation.spec_path),
        );
    }

    if let Some(triage) = &endpoint.triage {
        let target_index = match triage {
            Triage::RequestBody {
                operation_index, ..
            }
            | Triage::QueryParameter {
                operation_index, ..
            } => *operation_index,
        };
        let other_index = 1 - target_index;

        match triage {
            Triage::RequestBody { fields, .. } => {
                let fields = fields
                    .iter()
                    .map(|field| format!("\"{}\", ", escape_rust_string(field)))
                    .collect::<String>();
                let _ = write!(
                    source,
                    "const TRIAGE_BODY_FIELDS: &[&str] = &[{}];\n\n",
                    fields,
                );
                let _ = write!(
                    source,
                    r#"/// Matrix API Playground:
{}#[allow(clippy::unused_async)]
pub(crate) async fn handle(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    mut request: Request,
) -> Response {{
    if request_body_contains_fields(&mut request, TRIAGE_BODY_FIELDS).await {{
        {}(State(state), Path(path), request).await
    }} else {{
        {}(State(state), Path(path), request).await
    }}
}}

async fn request_body_contains_fields(
    request: &mut Request,
    fields: &[&str],
) -> bool {{
    let (parts, body) = std::mem::replace(request, Request::new(Body::empty())).into_parts();
    let bytes = match to_bytes(body, 1024 * 1024).await {{
        Ok(bytes) => bytes,
        Err(_) => {{
            *request = Request::from_parts(parts, Body::empty());
            return false;
        }}
    }};

    let result = serde_json::from_slice::<Value>(&bytes)
        .map(|value| {{
            fields
                .iter()
                .all(|field| value.get(field).is_some_and(|field| !field.is_null()))
        }})
        .unwrap_or(false);
    *request = Request::from_parts(parts, Body::from(bytes));
    result
}}

"#,
                    playground_links,
                    handler_name(&endpoint.operations[target_index].id),
                    handler_name(&endpoint.operations[other_index].id),
                );
            }
            Triage::QueryParameter { name, .. } => {
                let _ = write!(
                    source,
                    "const TRIAGE_QUERY_PARAMETER: &str = \"{}\";\n\n",
                    escape_rust_string(name),
                );
                let _ = write!(
                    source,
                    r#"/// Matrix API Playground:
{}#[allow(clippy::unused_async)]
pub(crate) async fn handle(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {{
    if request_query_contains(&request, TRIAGE_QUERY_PARAMETER) {{
        {}(State(state), Path(path), request).await
    }} else {{
        {}(State(state), Path(path), request).await
    }}
}}

fn request_query_contains(request: &Request, name: &str) -> bool {{
    let prefix = format!("{{name}}=");
    request
        .uri()
        .query()
        .is_some_and(|query| {{
            query
                .split('&')
                .any(|pair| pair == name || pair.starts_with(&prefix))
        }})
}}

"#,
                    playground_links,
                    handler_name(&endpoint.operations[target_index].id),
                    handler_name(&endpoint.operations[other_index].id),
                );
            }
        }
    } else {
        let _ = write!(
            source,
            r#"/// Matrix API Playground:
{}#[allow(clippy::unused_async)]
pub(crate) async fn handle(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {{
    {}(State(state), Path(path), request).await
}}

"#,
            playground_links,
            handler_name(&endpoint.operations[0].id),
        );
    }

    for (index, operation) in endpoint.operations.iter().enumerate() {
        let prefix = format!("OPERATION_{index}");
        let operation_playground_link = format!(
            "/// [{}]({})\n",
            escape_rust_string(&operation.id),
            escape_rust_string(&playground_url(operation)),
        );
        let _ = write!(
            source,
            r#"/// Matrix API Playground:
{}#[allow(clippy::unused_async)]
async fn {}(
    State(state): State<ServiceState>,
    Path(path): Path<HashMap<String, String>>,
    request: Request,
) -> Response {{
    state
        .handle(
            GeneratedEndpoint::new(
                {}_SOURCE_CATEGORIES,
                {}_OPERATION_IDS,
                METHOD,
                {}_SPEC_PATHS,
                ROUTE_PATH,
                AUTH_REQUIRED,
            ),
            path,
            request,
        )
        .await
}}

"#,
            operation_playground_link,
            handler_name(&operation.id),
            prefix,
            prefix,
            prefix,
        );
    }

    source
}

fn kebab_case(value: &str) -> String {
    value.replace(['_', '.'], "-").to_ascii_lowercase()
}

fn rust_snake_case(value: &str) -> String {
    let mut result = String::new();
    let mut previous_boundary = true;
    for character in value.chars() {
        if !character.is_ascii_alphanumeric() {
            if !previous_boundary {
                result.push('_');
                previous_boundary = true;
            }
            continue;
        }

        if character.is_ascii_uppercase() && !previous_boundary {
            result.push('_');
            result.push(character.to_ascii_lowercase());
        } else {
            result.push(character.to_ascii_lowercase());
        }
        previous_boundary = false;
    }
    result
}

fn leak_static(value: &str) -> &'static str {
    Box::leak(value.to_owned().into_boxed_str())
}

fn escape_cargo_string(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn escape_rust_string(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_category_and_operation_names() {
        assert_eq!(endpoint_version("/_matrix/client/v3/test"), "v3");
        assert_eq!(endpoint_version("/_matrix/client/v1/test"), "v1");
        assert_eq!(endpoint_version("/_matrix/client/versions"), "unversioned");
        assert_eq!(
            endpoint_name("get", "/_matrix/client/v3/profile/{userId}"),
            "get_matrix_client_profile_user_id"
        );
        assert_eq!(
            endpoint_name("get", "/_matrix/client/versions"),
            "get_matrix_client_versions"
        );
        assert_eq!(
            endpoint_version("/.well-known/matrix/client"),
            "unversioned"
        );
        assert_eq!(kebab_case("third_party.lookup"), "third-party-lookup");
        assert_eq!(rust_snake_case("thirdPartyLookup"), "third_party_lookup");
        assert_eq!(handler_name("inviteBy3PID"), "handle_invite_by3_pid");
        assert_eq!(handler_name("getEvents"), "handle_get_events");
        assert_eq!(
            playground_url(&GeneratedOperation {
                id: "inviteUser".to_owned(),
                method: "post".to_owned(),
                spec_path: "/rooms/{roomId}/invite".to_owned(),
                playground_path: "/_matrix/client/v3/rooms/{roomId}/invite ".to_owned(),
                route_path: "/rooms/{roomId}/invite".to_owned(),
                source_category: "inviting",
                auth_required: true,
                required_body_fields: Vec::new(),
                required_query_parameters: Vec::new(),
            }),
            "https://playground.matrix.org/#post-/_matrix/client/v3/rooms/-roomId-/invite-"
        );
    }

    #[test]
    fn nginx_regex_escapes_literals_and_replaces_path_parameters() {
        assert_eq!(
            nginx_regex_path("/_matrix/client/v3/rooms/{roomId}/invite"),
            "/_matrix/client/v3/rooms/[^/]+/invite"
        );
        assert_eq!(
            nginx_regex_path("/.well-known/matrix/client"),
            r"/\.well-known/matrix/client"
        );
    }

    #[test]
    fn treats_alternatives_with_an_empty_requirement_as_optional() {
        let required = BTreeMap::from([("accessToken".to_owned(), Vec::new())]);
        let optional = BTreeMap::new();
        assert!(auth_required(Some(&[required])));
        assert!(!auth_required(Some(&[optional])));
        assert!(!auth_required(None));
    }

    #[test]
    fn merges_operations_with_the_same_method_and_path() {
        let operations = vec![
            GeneratedOperation {
                id: "inviteUser".to_owned(),
                method: "post".to_owned(),
                spec_path: "/rooms/{roomId}/invite".to_owned(),
                playground_path: "/_matrix/client/v3/rooms/{roomId}/invite ".to_owned(),
                route_path: "/rooms/{roomId}/invite".to_owned(),
                source_category: "inviting",
                auth_required: true,
                required_body_fields: vec!["user_id".to_owned()],
                required_query_parameters: Vec::new(),
            },
            GeneratedOperation {
                id: "inviteBy3PID".to_owned(),
                method: "post".to_owned(),
                spec_path: "/rooms/{roomId}/invite".to_owned(),
                playground_path: "/_matrix/client/v3/rooms/{roomId}/invite".to_owned(),
                route_path: "/rooms/{roomId}/invite".to_owned(),
                source_category: "third_party_membership",
                auth_required: true,
                required_body_fields: vec![
                    "id_server".to_owned(),
                    "id_access_token".to_owned(),
                    "medium".to_owned(),
                    "address".to_owned(),
                ],
                required_query_parameters: Vec::new(),
            },
        ];

        let endpoints =
            endpoints_from_operations(operations).expect("merged endpoint construction");

        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0].endpoint_name, "post_rooms_room_id_invite");
        assert_eq!(endpoints[0].method, "post");
        assert_eq!(endpoints[0].route_path, "/rooms/{roomId}/invite");
        assert_eq!(endpoints[0].operations.len(), 2);
        assert!(matches!(
            &endpoints[0].triage,
            Some(Triage::RequestBody {
                operation_index: 0,
                fields,
            }) if fields == &vec!["user_id".to_owned()]
        ));

        let source = endpoint_source(&endpoints[0]);
        assert!(source.contains("async fn handle_invite_user("));
        assert!(source.contains("async fn handle_invite_by3_pid("));
        assert!(source.contains("request_body_contains_fields"));
        assert!(source.contains(
            "/// [inviteUser](https://playground.matrix.org/#post-/_matrix/client/v3/rooms/-roomId-/invite-)"
        ));
        assert!(source.contains(
            "/// [inviteBy3PID](https://playground.matrix.org/#post-/_matrix/client/v3/rooms/-roomId-/invite)"
        ));
        assert_eq!(source.matches("/// Matrix API Playground:").count(), 3);
        assert!(source.contains(
            "/// [inviteUser](https://playground.matrix.org/#post-/_matrix/client/v3/rooms/-roomId-/invite-)\n#[allow(clippy::unused_async)]"
        ));
    }

    #[test]
    fn routes_for_one_path_are_registered_once() {
        let category = Category {
            name: "test".to_owned(),
            package: "shitpost-client-server-test".to_owned(),
            crate_name: "shitpost_client_server_test".to_owned(),
            category: "test",
            source_categories: Vec::new(),
            endpoints: vec![
                GeneratedEndpoint {
                    endpoint_name: "get_test".to_owned(),
                    method: "get".to_owned(),
                    route_path: "/test".to_owned(),
                    auth_required: false,
                    operations: vec![GeneratedOperation {
                        id: "getTest".to_owned(),
                        method: "get".to_owned(),
                        spec_path: "/test".to_owned(),
                        playground_path: "/test".to_owned(),
                        route_path: "/test".to_owned(),
                        source_category: "test",
                        auth_required: false,
                        required_body_fields: Vec::new(),
                        required_query_parameters: Vec::new(),
                    }],
                    triage: None,
                },
                GeneratedEndpoint {
                    endpoint_name: "post_test".to_owned(),
                    method: "post".to_owned(),
                    route_path: "/test".to_owned(),
                    auth_required: false,
                    operations: vec![GeneratedOperation {
                        id: "postTest".to_owned(),
                        method: "post".to_owned(),
                        spec_path: "/test".to_owned(),
                        playground_path: "/test".to_owned(),
                        route_path: "/test".to_owned(),
                        source_category: "test",
                        auth_required: false,
                        required_body_fields: Vec::new(),
                        required_query_parameters: Vec::new(),
                    }],
                    triage: None,
                },
            ],
            operations: 2,
        };

        let source = routes_source(&category);

        assert_eq!(source.matches(".route(\"/test\"").count(), 1);
        assert!(source.contains("routing::get(endpoints::unversioned::get_test::handle)"));
        assert!(source.contains(".post(endpoints::unversioned::post_test::handle)"));
    }

    #[test]
    fn reads_matrix_v1_19_catalog_and_generates_one_upstream_per_path() {
        let spec_dir =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../specs/matrix-client-server/v1.19");
        let groups_path = spec_dir.join("service-groups.toml");
        let groups = read_groups(&groups_path).expect("service groups");
        let categories =
            read_categories(&spec_dir, "client-server", Some(&groups)).expect("spec catalog");
        let operations: usize = categories.iter().map(|category| category.operations).sum();
        let endpoints: usize = categories
            .iter()
            .map(|category| category.endpoints.len())
            .sum();
        let source_categories: usize = categories
            .iter()
            .map(|category| category.source_categories.len())
            .sum();

        assert_eq!(groups.len(), 16);
        assert_eq!(categories.len(), 16);
        assert_eq!(source_categories, 72);
        assert_eq!(operations, 166);
        assert_eq!(endpoints, 164);
        let endpoint_versions: BTreeMap<String, usize> = categories
            .iter()
            .flat_map(|category| category.endpoints.iter())
            .map(|endpoint| endpoint_version(&endpoint.route_path))
            .fold(BTreeMap::new(), |mut versions, version| {
                *versions.entry(version).or_default() += 1;
                versions
            });
        assert_eq!(endpoint_versions.get("v3"), Some(&138));
        assert_eq!(endpoint_versions.get("v1"), Some(&22));
        assert_eq!(endpoint_versions.get("unversioned"), Some(&4));

        let invite = categories
            .iter()
            .find(|category| category.name == "room-membership")
            .and_then(|category| {
                category.endpoints.iter().find(|endpoint| {
                    endpoint.method == "post"
                        && endpoint.route_path == "/_matrix/client/v3/rooms/{roomId}/invite"
                })
            })
            .expect("merged invite endpoint");
        assert_eq!(invite.operations.len(), 2);
        assert!(
            invite
                .operations
                .iter()
                .any(|operation| operation.id == "inviteUser")
        );
        assert!(
            invite
                .operations
                .iter()
                .any(|operation| operation.id == "inviteBy3PID")
        );
        assert!(matches!(
            &invite.triage,
            Some(Triage::RequestBody {
                operation_index: 0,
                fields,
            }) if fields == &vec!["user_id".to_owned()]
        ));

        let events = categories
            .iter()
            .find(|category| category.name == "sync")
            .and_then(|category| {
                category.endpoints.iter().find(|endpoint| {
                    endpoint.method == "get" && endpoint.route_path == "/_matrix/client/v3/events"
                })
            })
            .expect("merged events endpoint");
        assert_eq!(events.operations.len(), 2);
        assert!(
            events
                .operations
                .iter()
                .any(|operation| operation.id == "getEvents")
        );
        assert!(
            events
                .operations
                .iter()
                .any(|operation| operation.id == "peekEvents")
        );
        assert!(matches!(
            &events.triage,
            Some(Triage::QueryParameter {
                operation_index: 1,
                name,
            }) if name == "room_id"
        ));

        let nginx_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../operations/client-server/nginx.conf");
        let nginx = std::fs::read_to_string(nginx_path).expect("nginx template");
        assert_eq!(
            nginx
                .lines()
                .filter(|line| line.starts_with("map "))
                .count(),
            0
        );
        // 134 catalog routes plus 24 hand-written locations kept by HAND blocks.
        assert_eq!(
            nginx
                .lines()
                .filter(|line| line.starts_with("    location ~ "))
                .count(),
            158
        );
        assert!(!nginx.contains("X-Shitpost-Category"));
        assert!(!nginx.contains("$route_"));

        let first_location = nginx.find("    location ~ ").expect("nginx route location");
        let listen = nginx
            .find("server {\n    listen 8080;")
            .expect("nginx server block");
        assert!(listen < first_location);
        assert_eq!(nginx.matches('{').count(), nginx.matches('}').count());
    }

    #[test]
    fn extracts_multiple_hand_blocks() {
        let text = "a\n// BEGIN HAND one\nx\n// END HAND one\nb\n// BEGIN HAND two\ny\n// END HAND two\nc\n";
        let blocks = hand_blocks(text).unwrap();
        assert_eq!(blocks.len(), 2, "{blocks:?}");
        assert_eq!(blocks["one"], "// BEGIN HAND one\nx\n// END HAND one\n");
        assert_eq!(blocks["two"], "// BEGIN HAND two\ny\n// END HAND two\n");
    }
}
