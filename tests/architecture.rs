//! 六边形架构的依赖规则:核心(领域模型、端口、用例)不认识 Web 框架、数据库、消息队列;依赖只向内指。
//!
//! 由 rust-style-kit 的 rust-hexagonal skill 提供。复制到 `tests/architecture.rs` 后,只改下面的 [`RULES`]
//! 和 [`CORE_MANIFEST`],别的不用动。路径都相对这个包的 `Cargo.toml` 所在目录,用 `/` 分隔。

use std::fs;
use std::path::{Path, PathBuf};

/// 一条规则:`root` 下的 `.rs` 文件(`except` 放行的除外)不许点名 `crates` 里的任何一个。
struct Rule {
    /// 要检查的目录,如 `"crates/core/src"` 或 `"src"`。
    root: &'static str,
    /// 放行的路径:相对 `root` 的路径以它开头,或其中某一层目录 / 文件名以它开头。
    /// `"adapters/"` 放行每个模块的 `adapters/` 目录,`"pg_"` 放行所有 `pg_*.rs`,`"main.rs"` 放行组合根。
    except: &'static [&'static str],
    /// 不许出现的 crate(按代码里写的名字,连字符换成下划线)。
    crates: &'static [&'static str],
    /// 失败时告诉人为什么。
    reason: &'static str,
}

/// 框架、数据库、消息、HTTP 客户端:核心一个都不该认识。按项目实际用到的增减。
const OUTER_CRATES: &[&str] = &[
    "axum",
    "actix_web",
    "tower",
    "tower_http",
    "hyper",
    "http",
    "reqwest",
    "sqlx",
    "diesel",
    "sea_query",
    "sea_orm",
    "redis",
    "async_nats",
    "rdkafka",
    "aws_sdk_s3",
    "tonic",
    "utoipa",
];

// ↓↓↓ 按项目改这里 ↓↓↓

/// 核心是独立 crate 时填它的 Cargo.toml(编译器就会挡住核心 import 框架);单 crate 项目填 `None`。
const CORE_MANIFEST: Option<&str> = None;

/// 平铺的库:`src` 下除了 PG 适配器(`pg_*.rs`),都是核心 —— 领域类型、端口、服务、内存实现。
const RULES: &[Rule] = &[Rule {
    root: "src",
    except: &["pg_"],
    crates: OUTER_CRATES,
    reason: "核心不依赖数据库:SQL、行结构、sea-query 表标识放 repo/pg_*.rs",
}];

// ↑↑↑ 按项目改这里 ↑↑↑

fn package_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn rust_files(directory: &Path, found: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("读不了目录 {}:{error}", directory.display()));
    for entry in entries {
        let path = entry.expect("读目录项").path();
        if path.is_dir() {
            rust_files(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

/// 去掉注释后的代码部分(含 `///`、`//!`)。
fn code_part(line: &str) -> &str {
    line.find("//").map_or(line, |position| &line[..position])
}

/// `line` 是否以路径的形式点名了 `krate`:`krate::…`、`use krate;`、`use krate as …`、`use krate::{…}`。
fn names_crate(line: &str, krate: &str) -> bool {
    let bytes = line.as_bytes();
    let mut from = 0;
    while let Some(offset) = line[from..].find(krate) {
        let start = from + offset;
        let end = start + krate.len();
        let starts_word = start == 0 || {
            let before = char::from(bytes[start - 1]);
            !(before.is_alphanumeric() || before == '_' || before == ':')
        };
        let rest = &line[end..];
        let used_as_path = rest.starts_with("::")
            || (line[..start].trim_end().ends_with("use")
                && (rest.starts_with(';') || rest.starts_with(" as ")));
        if starts_word && used_as_path {
            return true;
        }
        from = end;
    }
    false
}

/// `relative` 以 `allowed` 开头,或其中某一层(`/` 之后)以它开头。
fn is_allowed(relative: &str, allowed: &str) -> bool {
    relative.starts_with(allowed) || relative.contains(&format!("/{allowed}"))
}

/// 某个 TOML 段里声明的包名(段内每行 `name = …` 或 `name.workspace = true`)。
fn packages_in(manifest: &str, section: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut inside = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            inside = line == section;
            continue;
        }
        if !inside || line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((name, _)) = line.split_once('=') {
            let name = name.split('.').next().unwrap_or(name);
            names.push(name.trim().trim_matches('"').replace('-', "_"));
        }
    }
    names
}

#[test]
fn core_manifest_has_no_outer_dependencies() {
    let Some(manifest) = CORE_MANIFEST else {
        return;
    };
    let text = fs::read_to_string(package_dir().join(manifest))
        .unwrap_or_else(|error| panic!("读不了 {manifest}:{error}"));
    let dependencies = packages_in(&text, "[dependencies]");
    let outer: Vec<&String> = dependencies
        .iter()
        .filter(|name| OUTER_CRATES.contains(&name.as_str()))
        .collect();
    assert!(
        outer.is_empty(),
        "{manifest} 依赖了 {outer:?}:核心不依赖框架和数据库,这类代码放适配器"
    );
}

#[test]
fn sources_follow_dependency_rules() {
    let mut problems = Vec::new();
    for rule in RULES {
        let root = package_dir().join(rule.root);
        let mut files = Vec::new();
        rust_files(&root, &mut files);
        assert!(
            !files.is_empty(),
            "{} 下没有 .rs 文件:RULES 里的路径写错了?",
            rule.root
        );
        for file in files {
            let relative = file
                .strip_prefix(&root)
                .expect("文件在 root 下")
                .to_string_lossy()
                .replace('\\', "/");
            if rule
                .except
                .iter()
                .any(|allowed| is_allowed(&relative, allowed))
            {
                continue;
            }
            let source = fs::read_to_string(&file).expect("读源文件");
            for (index, line) in source.lines().enumerate() {
                let code = code_part(line);
                for krate in rule.crates {
                    if names_crate(code, krate) {
                        problems.push(format!(
                            "{}/{relative}:{}:用了 `{krate}`({})",
                            rule.root,
                            index + 1,
                            rule.reason
                        ));
                    }
                }
            }
        }
    }
    assert!(
        problems.is_empty(),
        "违反依赖规则 {} 处:\n{}",
        problems.len(),
        problems.join("\n")
    );
}
