use crate::ast::AstLanguage;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use tree_sitter::{Node, Parser};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolEntry {
    pub name: String,
    pub kind: String,
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    pub signature: String,
    pub calls: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileIndexData {
    pub file: String,
    pub imports: Vec<String>,
    pub symbols: Vec<SymbolEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallerHit {
    pub caller_symbol: String,
    pub file: String,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImpactSummary {
    pub target: String,
    pub direct_callers: Vec<CallerHit>,
    pub affected_files: Vec<String>,
    pub transitive_symbols: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyChain {
    pub from: String,
    pub to: String,
    pub found: bool,
    pub chain: Vec<String>,
}

/// Extract Tree-sitter AST symbols, imports, and outgoing call names for a single file.
pub fn extract_file_semantics(path: &str, source: &str) -> FileIndexData {
    let Some(lang) = AstLanguage::from_hint(path) else {
        return FileIndexData {
            file: path.to_string(),
            imports: Vec::new(),
            symbols: Vec::new(),
        };
    };

    let mut parser = Parser::new();
    if parser.set_language(&lang.tree_sitter_language()).is_err() {
        return FileIndexData {
            file: path.to_string(),
            imports: Vec::new(),
            symbols: Vec::new(),
        };
    }

    let Some(tree) = parser.parse(source, None) else {
        return FileIndexData {
            file: path.to_string(),
            imports: Vec::new(),
            symbols: Vec::new(),
        };
    };

    let src_bytes = source.as_bytes();
    let lines: Vec<&str> = source.lines().collect();
    let mut imports = Vec::new();
    let mut symbols = Vec::new();

    collect_node(
        tree.root_node(),
        path,
        src_bytes,
        &lines,
        &mut imports,
        &mut symbols,
    );

    FileIndexData {
        file: path.to_string(),
        imports,
        symbols,
    }
}

fn node_text(node: Node<'_>, src: &[u8]) -> String {
    std::str::from_utf8(&src[node.start_byte()..node.end_byte()])
        .unwrap_or("")
        .trim()
        .to_string()
}

fn first_identifier(node: Node<'_>, src: &[u8]) -> Option<String> {
    if let Some(name_node) = node.child_by_field_name("name") {
        let s = node_text(name_node, src);
        if !s.is_empty() {
            return Some(s);
        }
    }
    if let Some(decl_node) = node.child_by_field_name("declarator") {
        if let Some(nested) = first_identifier(decl_node, src) {
            return Some(nested);
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        let k = child.kind();
        if k == "identifier"
            || k == "type_identifier"
            || k == "property_identifier"
            || k == "field_identifier"
            || k == "constant"
            || k == "name"
        {
            let s = node_text(child, src);
            if !s.is_empty() {
                return Some(s);
            }
        }
        if k == "function_declarator"
            || k == "pointer_declarator"
            || k == "reference_declarator"
            || k == "qualified_identifier"
            || k == "object_reference"
        {
            if let Some(nested) = first_identifier(child, src) {
                return Some(nested);
            }
        }
    }
    None
}

fn collect_calls_in_subtree(node: Node<'_>, src: &[u8], out: &mut BTreeSet<String>) {
    let kind = node.kind();
    if matches!(
        kind,
        "call_expression"
            | "call"
            | "method_invocation"
            | "invocation_expression"
            | "function_call_expression"
            | "member_call_expression"
            | "scoped_call_expression"
            | "invocation"
    ) {
        if let Some(fn_node) = node
            .child_by_field_name("name")
            .or_else(|| node.child_by_field_name("method"))
            .or_else(|| node.child_by_field_name("function"))
            .or_else(|| node.child(0))
        {
            let raw = node_text(fn_node, src);
            let callee = raw
                .rsplit(['.', ':', '>'])
                .next()
                .unwrap_or(&raw)
                .trim()
                .to_string();
            if !callee.is_empty() && callee.len() <= 64 {
                out.insert(callee);
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_calls_in_subtree(child, src, out);
    }
}

fn collect_node(
    node: Node<'_>,
    file: &str,
    src: &[u8],
    lines: &[&str],
    imports: &mut Vec<String>,
    symbols: &mut Vec<SymbolEntry>,
) {
    let kind = node.kind();
    if kind.contains("import")
        || matches!(
            kind,
            "use_declaration"
                | "preproc_include"
                | "using_directive"
                | "namespace_use_declaration"
                | "package_declaration"
        )
    {
        let txt = node_text(node, src);
        if !txt.is_empty() {
            imports.push(txt.lines().next().unwrap_or("").to_string());
        }
        return;
    }

    let is_symbol = matches!(
        kind,
        "function_declaration"
            | "method_definition"
            | "class_declaration"
            | "interface_declaration"
            | "type_alias_declaration"
            | "function_item"
            | "struct_item"
            | "enum_item"
            | "impl_item"
            | "function_definition"
            | "class_definition"
            | "method_declaration"
            | "constructor_declaration"
            | "type_declaration"
            | "struct_specifier"
            | "class_specifier"
            | "namespace_definition"
            | "method"
            | "singleton_method"
            | "class"
            | "module"
            | "create_table"
            | "create_view"
            | "create_function"
            | "create_procedure"
    );

    if is_symbol {
        if let Some(name) = first_identifier(node, src) {
            let start_line = node.start_position().row + 1;
            let end_line = node.end_position().row + 1;
            let sig = lines
                .get(node.start_position().row)
                .copied()
                .unwrap_or("")
                .trim()
                .chars()
                .take(120)
                .collect();
            let mut calls = BTreeSet::new();
            collect_calls_in_subtree(node, src, &mut calls);
            calls.remove(&name);

            symbols.push(SymbolEntry {
                name,
                kind: kind.to_string(),
                file: file.to_string(),
                start_line,
                end_line,
                signature: sig,
                calls: calls.into_iter().collect(),
            });
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_node(child, file, src, lines, imports, symbols);
    }
}

/// Compute cross-file callers and transitive impact graph from extracted symbols.
pub fn analyze_symbol_impact(all_symbols: &[SymbolEntry], target: &str) -> ImpactSummary {
    let mut reverse: BTreeMap<String, Vec<CallerHit>> = BTreeMap::new();
    for sym in all_symbols {
        for callee in &sym.calls {
            reverse.entry(callee.clone()).or_default().push(CallerHit {
                caller_symbol: sym.name.clone(),
                file: sym.file.clone(),
                line: sym.start_line,
            });
        }
    }

    let direct = reverse.get(target).cloned().unwrap_or_default();
    let mut affected_files = BTreeSet::new();
    let mut visited = BTreeSet::new();
    visited.insert(target.to_string());

    for hit in &direct {
        affected_files.insert(hit.file.clone());
        visited.insert(hit.caller_symbol.clone());
    }
    for hit in &direct {
        if let Some(second_hop) = reverse.get(&hit.caller_symbol) {
            for h2 in second_hop {
                affected_files.insert(h2.file.clone());
                visited.insert(h2.caller_symbol.clone());
            }
        }
    }
    visited.remove(target);

    ImpactSummary {
        target: target.to_string(),
        direct_callers: direct,
        affected_files: affected_files.into_iter().collect(),
        transitive_symbols: visited.into_iter().collect(),
    }
}

/// Find the shortest call path from `from` symbol to `to` symbol via BFS.
pub fn find_dependency_path(all_symbols: &[SymbolEntry], from: &str, to: &str) -> DependencyChain {
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for sym in all_symbols {
        adj.entry(sym.name.clone())
            .or_default()
            .extend(sym.calls.clone());
    }

    let mut queue = VecDeque::new();
    let mut parent: BTreeMap<String, Option<String>> = BTreeMap::new();
    queue.push_back(from.to_string());
    parent.insert(from.to_string(), None);

    let mut found = from == to;
    while !found {
        let Some(cur) = queue.pop_front() else {
            break;
        };
        if let Some(neighbors) = adj.get(&cur) {
            for next in neighbors {
                if !parent.contains_key(next) {
                    parent.insert(next.clone(), Some(cur.clone()));
                    if next == to {
                        found = true;
                        break;
                    }
                    queue.push_back(next.clone());
                }
            }
        }
    }

    if !found {
        return DependencyChain {
            from: from.to_string(),
            to: to.to_string(),
            found: false,
            chain: Vec::new(),
        };
    }

    let mut chain = Vec::new();
    let mut cur = Some(to.to_string());
    while let Some(name) = cur {
        chain.push(name.clone());
        cur = parent.get(&name).and_then(|p| p.clone());
    }
    chain.reverse();

    DependencyChain {
        from: from.to_string(),
        to: to.to_string(),
        found: true,
        chain,
    }
}

/// Suggest top `limit` related caller/callee files for speculative pre-fetching around `target_file`.
pub fn suggest_prefetch_files(
    all_symbols: &[SymbolEntry],
    target_file: &str,
    limit: usize,
) -> Vec<String> {
    let mut exported = BTreeSet::new();
    let mut outgoing = BTreeSet::new();
    for sym in all_symbols.iter().filter(|s| s.file == target_file) {
        exported.insert(sym.name.as_str());
        for callee in &sym.calls {
            outgoing.insert(callee.as_str());
        }
    }

    let mut scores: BTreeMap<String, usize> = BTreeMap::new();
    for sym in all_symbols.iter().filter(|s| s.file != target_file) {
        let mut pts = 0;
        if outgoing.contains(sym.name.as_str()) {
            pts += 4;
        }
        if sym.calls.iter().any(|c| exported.contains(c.as_str())) {
            pts += 3;
        }
        if pts > 0 {
            *scores.entry(sym.file.clone()).or_insert(0) += pts;
        }
    }

    let mut ranked: Vec<(String, usize)> = scores.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ranked
        .into_iter()
        .take(limit.max(1))
        .map(|(file, _)| file)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_symbols_calls_and_cross_file_impact() {
        let a = extract_file_semantics(
            "src/auth.ts",
            "import { db } from './db';\nexport function verifyToken(raw: string): boolean {\n  return db.lookup(raw);\n}\n",
        );
        let b = extract_file_semantics(
            "src/handler.ts",
            "export function handleRequest() {\n  return verifyToken('abc');\n}\n",
        );
        assert!(a.symbols.iter().any(|s| s.name == "verifyToken"));
        assert!(a.symbols[0].calls.contains(&"lookup".to_string()));
        assert!(b.symbols[0].calls.contains(&"verifyToken".to_string()));

        let mut all = a.symbols;
        all.extend(b.symbols);
        let impact = analyze_symbol_impact(&all, "verifyToken");
        assert_eq!(impact.direct_callers.len(), 1);
        assert_eq!(impact.direct_callers[0].caller_symbol, "handleRequest");
        assert_eq!(impact.affected_files, vec!["src/handler.ts".to_string()]);

        let chain = find_dependency_path(&all, "handleRequest", "lookup");
        assert!(chain.found);
        assert_eq!(
            chain.chain,
            vec![
                "handleRequest".to_string(),
                "verifyToken".to_string(),
                "lookup".to_string()
            ]
        );

        let prefetch = suggest_prefetch_files(&all, "src/auth.ts", 2);
        assert_eq!(prefetch, vec!["src/handler.ts".to_string()]);
    }

    #[test]
    fn extracts_java_cpp_csharp_sql_semantics() {
        let java = extract_file_semantics(
            "src/AuthService.java",
            "import java.util.List;\npublic class AuthService {\n  public boolean verifyUser(String u) {\n    return storeLookup(u);\n  }\n}\n",
        );
        assert!(!java.imports.is_empty());
        assert!(java.symbols.iter().any(|s| s.name == "verifyUser"));
        assert!(java.symbols.iter().any(|s| s.calls.contains(&"storeLookup".to_string())));

        let cpp = extract_file_semantics(
            "native/engine.cpp",
            "#include <string>\nint runKernel(int x) {\n  return helperStep(x);\n}\n",
        );
        assert!(!cpp.imports.is_empty());
        assert!(cpp.symbols.iter().any(|s| s.name == "runKernel"));
        assert!(cpp.symbols.iter().any(|s| s.calls.contains(&"helperStep".to_string())));

        let cs = extract_file_semantics(
            "App/TokenGate.cs",
            "using System;\npublic class TokenGate {\n  public bool Check(string s) {\n    return ValidateCore(s);\n  }\n}\n",
        );
        assert!(!cs.imports.is_empty());
        assert!(cs.symbols.iter().any(|s| s.name == "Check"));
        assert!(cs.symbols.iter().any(|s| s.calls.contains(&"ValidateCore".to_string())));

        let sql = extract_file_semantics(
            "db/schema.sql",
            "CREATE TABLE audit_events (\n  id BIGINT PRIMARY KEY,\n  actor TEXT\n);\n",
        );
        assert!(sql.symbols.iter().any(|s| s.name == "audit_events"));
    }
}
