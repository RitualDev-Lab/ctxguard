use serde::{Deserialize, Serialize};
use tree_sitter::{Language, Node, Parser};

/// Supported programming languages for Tree-sitter AST code skeletons.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AstLanguage {
    TypeScript,
    Tsx,
    JavaScript,
    Python,
    Rust,
    Go,
    Java,
    C,
    Cpp,
    CSharp,
    Sql,
    Ruby,
    Php,
}

impl AstLanguage {
    /// Infer AST language from a file extension or explicit label.
    pub fn from_hint(path_or_lang: &str) -> Option<Self> {
        let lower = path_or_lang.trim().to_ascii_lowercase();
        if lower == "ts" || lower == "typescript" || lower.ends_with(".ts") || lower.ends_with(".mts") || lower.ends_with(".cts") {
            return Some(Self::TypeScript);
        }
        if lower == "tsx" || lower.ends_with(".tsx") {
            return Some(Self::Tsx);
        }
        if lower == "js"
            || lower == "jsx"
            || lower == "javascript"
            || lower.ends_with(".js")
            || lower.ends_with(".mjs")
            || lower.ends_with(".cjs")
            || lower.ends_with(".jsx")
        {
            return Some(Self::JavaScript);
        }
        if lower == "py" || lower == "python" || lower.ends_with(".py") || lower.ends_with(".pyi") {
            return Some(Self::Python);
        }
        if lower == "rs" || lower == "rust" || lower.ends_with(".rs") {
            return Some(Self::Rust);
        }
        if lower == "go" || lower == "golang" || lower.ends_with(".go") {
            return Some(Self::Go);
        }
        if lower == "java" || lower.ends_with(".java") {
            return Some(Self::Java);
        }
        if lower == "c" || lower.ends_with(".c") || lower.ends_with(".h") {
            return Some(Self::C);
        }
        if lower == "cpp"
            || lower == "c++"
            || lower == "cxx"
            || lower.ends_with(".cpp")
            || lower.ends_with(".cc")
            || lower.ends_with(".cxx")
            || lower.ends_with(".hpp")
            || lower.ends_with(".hh")
            || lower.ends_with(".hxx")
        {
            return Some(Self::Cpp);
        }
        if lower == "cs" || lower == "csharp" || lower == "c#" || lower.ends_with(".cs") {
            return Some(Self::CSharp);
        }
        if lower == "sql" || lower.ends_with(".sql") {
            return Some(Self::Sql);
        }
        if lower == "rb" || lower == "ruby" || lower.ends_with(".rb") {
            return Some(Self::Ruby);
        }
        if lower == "php" || lower.ends_with(".php") {
            return Some(Self::Php);
        }
        None
    }

    pub fn tree_sitter_language(self) -> Language {
        match self {
            Self::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Self::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Self::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            Self::Python => tree_sitter_python::LANGUAGE.into(),
            Self::Rust => tree_sitter_rust::LANGUAGE.into(),
            Self::Go => tree_sitter_go::LANGUAGE.into(),
            Self::Java => tree_sitter_java::LANGUAGE.into(),
            Self::C => tree_sitter_c::LANGUAGE.into(),
            Self::Cpp => tree_sitter_cpp::LANGUAGE.into(),
            Self::CSharp => tree_sitter_c_sharp::LANGUAGE.into(),
            Self::Sql => tree_sitter_sequel::LANGUAGE.into(),
            Self::Ruby => tree_sitter_ruby::LANGUAGE.into(),
            Self::Php => tree_sitter_php::LANGUAGE_PHP.into(),
        }
    }
}

/// Controls AST skeleton generation thresholds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkeletonOptions {
    /// Files with fewer lines than this threshold are returned untouched.
    pub min_lines_to_outline: usize,
    /// Minimum body lines required before folding an implementation block.
    pub min_body_lines_to_fold: usize,
}

impl Default for SkeletonOptions {
    fn default() -> Self {
        Self {
            min_lines_to_outline: 60,
            min_body_lines_to_fold: 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FoldRange {
    start_byte: usize,
    end_byte: usize,
    replacement: String,
}

/// Extract a Tree-sitter AST code skeleton preserving imports, types, signatures, and `# L<start>-L<end>` markers.
pub fn outline_code(
    source: &str,
    lang: AstLanguage,
    options: &SkeletonOptions,
) -> Result<String, String> {
    let total_lines = source.lines().count();
    if total_lines < options.min_lines_to_outline {
        return Ok(source.to_string());
    }

    let mut parser = Parser::new();
    parser
        .set_language(&lang.tree_sitter_language())
        .map_err(|e| format!("failed to load tree-sitter language: {e}"))?;

    let tree = parser
        .parse(source, None)
        .ok_or_else(|| "tree-sitter failed to parse source".to_string())?;

    let mut folds: Vec<FoldRange> = Vec::new();
    collect_folds(tree.root_node(), source, lang, options.min_body_lines_to_fold, &mut folds);

    if folds.is_empty() {
        return Ok(source.to_string());
    }

    // Sort and filter overlapping fold ranges (keep outermost folds).
    folds.sort_by_key(|f| (f.start_byte, std::cmp::Reverse(f.end_byte)));
    let mut non_overlapping: Vec<FoldRange> = Vec::new();
    let mut last_end = 0usize;
    for fold in folds {
        if fold.start_byte >= last_end && fold.start_byte < fold.end_byte && fold.end_byte <= source.len() {
            last_end = fold.end_byte;
            non_overlapping.push(fold);
        }
    }

    let mut out = String::with_capacity(source.len() / 2);
    let mut cursor = 0usize;
    for fold in non_overlapping {
        if cursor <= fold.start_byte {
            out.push_str(&source[cursor..fold.start_byte]);
            out.push_str(&fold.replacement);
            cursor = fold.end_byte;
        }
    }
    if cursor < source.len() {
        out.push_str(&source[cursor..]);
    }

    Ok(format!(
        "// [ctxguard: AST skeleton of {} lines — request ctx_read_span(start_line, end_line) for full body]\n{}",
        total_lines, out
    ))
}

fn body_child_for_node<'a>(node: Node<'a>, lang: AstLanguage) -> Option<Node<'a>> {
    match lang {
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => match node.kind() {
            "function_declaration"
            | "generator_function_declaration"
            | "method_definition"
            | "arrow_function"
            | "function_expression" => node.child_by_field_name("body").filter(|b| b.kind() == "statement_block"),
            _ => None,
        },
        AstLanguage::Python => match node.kind() {
            "function_definition" => node.child_by_field_name("body").filter(|b| b.kind() == "block"),
            _ => None,
        },
        AstLanguage::Rust => match node.kind() {
            "function_item" => node.child_by_field_name("body").filter(|b| b.kind() == "block"),
            _ => None,
        },
        AstLanguage::Go => match node.kind() {
            "function_declaration" | "method_declaration" | "func_literal" => {
                node.child_by_field_name("body").filter(|b| b.kind() == "block")
            }
            _ => None,
        },
        AstLanguage::Java => match node.kind() {
            "method_declaration" | "constructor_declaration" => node
                .child_by_field_name("body")
                .filter(|b| b.kind() == "block" || b.kind() == "constructor_body"),
            _ => None,
        },
        AstLanguage::C | AstLanguage::Cpp => match node.kind() {
            "function_definition" => node
                .child_by_field_name("body")
                .filter(|b| b.kind() == "compound_statement"),
            _ => None,
        },
        AstLanguage::CSharp => match node.kind() {
            "method_declaration" | "constructor_declaration" | "local_function_statement" => node
                .child_by_field_name("body")
                .filter(|b| b.kind() == "block"),
            _ => None,
        },
        AstLanguage::Sql => match node.kind() {
            "create_table" => find_first_child_kind(node, "column_definitions"),
            "create_function" => find_first_child_kind(node, "function_body")
                .or_else(|| find_first_child_kind(node, "block")),
            _ => None,
        },
        AstLanguage::Ruby => match node.kind() {
            "method" | "singleton_method" => node
                .child_by_field_name("body")
                .filter(|b| b.kind() == "body_statement"),
            _ => None,
        },
        AstLanguage::Php => match node.kind() {
            "function_definition" | "method_declaration" => node
                .child_by_field_name("body")
                .filter(|b| b.kind() == "compound_statement"),
            _ => None,
        },
    }
}

fn find_first_child_kind<'a>(node: Node<'a>, target_kind: &str) -> Option<Node<'a>> {
    let mut cursor = node.walk();
    let found = node.children(&mut cursor).find(|c| c.kind() == target_kind);
    found
}

fn collect_folds(
    node: Node,
    source: &str,
    lang: AstLanguage,
    min_body_lines: usize,
    folds: &mut Vec<FoldRange>,
) {
    if let Some(body) = body_child_for_node(node, lang) {
        let start_row = node.start_position().row + 1;
        let end_row = node.end_position().row + 1;
        let body_lines = body.end_position().row.saturating_sub(body.start_position().row) + 1;

        if body_lines >= min_body_lines {
            let replacement = match lang {
                AstLanguage::Python => {
                    let indent = line_indent_at(source, body.start_byte());
                    format!("{indent}... # [L{start_row}-L{end_row}: {body_lines} lines]")
                }
                AstLanguage::Ruby => {
                    let indent = line_indent_at(source, body.start_byte());
                    format!("{indent}# ... [L{start_row}-L{end_row}: {body_lines} lines]")
                }
                AstLanguage::Sql => {
                    format!("( /* ... L{start_row}-L{end_row} ({body_lines} lines) */ )")
                }
                _ => format!("{{ /* ... L{start_row}-L{end_row} ({body_lines} lines) */ }}"),
            };

            folds.push(FoldRange {
                start_byte: body.start_byte(),
                end_byte: body.end_byte(),
                replacement,
            });
            return;
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_folds(child, source, lang, min_body_lines, folds);
    }
}

fn line_indent_at(source: &str, byte_idx: usize) -> String {
    let prefix = &source[..byte_idx.min(source.len())];
    let line_start = prefix.rfind('\n').map(|i| i + 1).unwrap_or(0);
    source[line_start..byte_idx]
        .chars()
        .take_while(|c| *c == ' ' || *c == '\t')
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_typescript_function_bodies_with_line_spans() {
        let src = r#"
import fs from "node:fs";

export interface Config {
  port: number;
}

export function startServer(cfg: Config): void {
  const step1 = cfg.port + 1;
  const step2 = step1 + 1;
  const step3 = step2 + 1;
  const step4 = step3 + 1;
  console.log(step4);
}
"#;
        let opts = SkeletonOptions {
            min_lines_to_outline: 5,
            min_body_lines_to_fold: 3,
        };
        let out = outline_code(src, AstLanguage::TypeScript, &opts).expect("outline ts");
        assert!(out.contains("export interface Config"));
        assert!(out.contains("export function startServer(cfg: Config): void"));
        assert!(out.contains("/* ... L"));
        assert!(!out.contains("const step3"));
    }

    #[test]
    fn folds_python_rust_and_go_functions() {
        let opts = SkeletonOptions {
            min_lines_to_outline: 4,
            min_body_lines_to_fold: 3,
        };

        let py = "def process(x: int) -> int:\n    a = x + 1\n    b = a + 2\n    return b\n";
        let py_out = outline_code(py, AstLanguage::Python, &opts).expect("outline py");
        assert!(py_out.contains("def process(x: int) -> int:"));
        assert!(py_out.contains("... # [L1-L4:"));
        assert!(!py_out.contains("b = a + 2"));

        let rs = "pub fn compute(n: usize) -> usize {\n    let a = n + 1;\n    let b = a * 2;\n    b\n}\n";
        let rs_out = outline_code(rs, AstLanguage::Rust, &opts).expect("outline rs");
        assert!(rs_out.contains("pub fn compute(n: usize) -> usize"));
        assert!(rs_out.contains("/* ... L1-L5"));
        assert!(!rs_out.contains("let b = a * 2"));

        let go = "package main\nfunc Run(x int) int {\n\ta := x + 1\n\tb := a + 2\n\treturn b\n}\n";
        let go_out = outline_code(go, AstLanguage::Go, &opts).expect("outline go");
        assert!(go_out.contains("func Run(x int) int"));
        assert!(go_out.contains("/* ... L2-L6"));
        assert!(!go_out.contains("b := a + 2"));
    }

    #[test]
    fn folds_polyglot_java_c_cpp_csharp_sql_ruby_php() {
        let opts = SkeletonOptions {
            min_lines_to_outline: 4,
            min_body_lines_to_fold: 3,
        };

        assert_eq!(AstLanguage::from_hint("Service.java"), Some(AstLanguage::Java));
        assert_eq!(AstLanguage::from_hint("main.c"), Some(AstLanguage::C));
        assert_eq!(AstLanguage::from_hint("engine.cpp"), Some(AstLanguage::Cpp));
        assert_eq!(AstLanguage::from_hint("Controller.cs"), Some(AstLanguage::CSharp));
        assert_eq!(AstLanguage::from_hint("schema.sql"), Some(AstLanguage::Sql));
        assert_eq!(AstLanguage::from_hint("app.rb"), Some(AstLanguage::Ruby));
        assert_eq!(AstLanguage::from_hint("index.php"), Some(AstLanguage::Php));

        let java = "package com.demo;\npublic class Auth {\n  public boolean login(String u) {\n    int a = 1;\n    int b = a + 2;\n    return b > 0;\n  }\n}\n";
        let java_out = outline_code(java, AstLanguage::Java, &opts).expect("outline java");
        assert!(java_out.contains("public boolean login(String u)"));
        assert!(java_out.contains("/* ... L3-L7"));
        assert!(!java_out.contains("int b = a + 2;"));

        let c_src = "#include <stdio.h>\nint add(int x) {\n  int a = x + 1;\n  int b = a + 2;\n  return b;\n}\n";
        let c_out = outline_code(c_src, AstLanguage::C, &opts).expect("outline c");
        assert!(c_out.contains("int add(int x)"));
        assert!(c_out.contains("/* ... L2-L6"));

        let cpp = "namespace core {\nint compute(int x) {\n  int a = x + 1;\n  int b = a + 2;\n  return b;\n}\n}\n";
        let cpp_out = outline_code(cpp, AstLanguage::Cpp, &opts).expect("outline cpp");
        assert!(cpp_out.contains("int compute(int x)"));
        assert!(cpp_out.contains("/* ... L2-L6"));

        let cs = "using System;\npublic class Repo {\n  public int Count() {\n    var x = 1;\n    var y = x + 2;\n    return y;\n  }\n}\n";
        let cs_out = outline_code(cs, AstLanguage::CSharp, &opts).expect("outline cs");
        assert!(cs_out.contains("public int Count()"));
        assert!(cs_out.contains("/* ... L3-L7"));

        let sql = "CREATE TABLE users (\n  id INT PRIMARY KEY,\n  email TEXT NOT NULL,\n  created_at TIMESTAMP\n);\n";
        let sql_out = outline_code(sql, AstLanguage::Sql, &opts).expect("outline sql");
        assert!(sql_out.contains("CREATE TABLE users"));
        assert!(sql_out.contains("/* ... L1-L5"));

        let rb = "class Worker\n  def run(x)\n    a = x + 1\n    b = a + 2\n    b\n  end\nend\n";
        let rb_out = outline_code(rb, AstLanguage::Ruby, &opts).expect("outline rb");
        assert!(rb_out.contains("def run(x)"));
        assert!(rb_out.contains("# ... [L2-L6"));

        let php = "<?php\nfunction handleReq($x) {\n  $a = $x + 1;\n  $b = $a + 2;\n  return $b;\n}\n";
        let php_out = outline_code(php, AstLanguage::Php, &opts).expect("outline php");
        assert!(php_out.contains("function handleReq($x)"));
        assert!(php_out.contains("/* ... L2-L6"));
    }
}
