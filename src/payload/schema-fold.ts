export type SchemaFoldKind = "openapi" | "graphql" | "tabular_db" | "none";

export interface ColumnSummary {
  types: string[];
  non_null: number;
  null_count: number;
  min?: number;
  max?: number;
  enum_values?: string[];
}

export interface SchemaFoldOutcome {
  matched: boolean;
  kind: SchemaFoldKind;
  result: unknown;
}

function summarizeScalarType(val: unknown): string {
  if (val === null) return "null";
  if (Array.isArray(val)) return "array";
  return typeof val;
}

function summarizeColumnRows(rows: Array<Record<string, unknown>>): Record<string, ColumnSummary> {
  const cols = new Map<
    string,
    {
      types: Set<string>;
      nonNull: number;
      nullCount: number;
      min?: number;
      max?: number;
      distinctStrings: Set<string>;
      tooManyStrings: boolean;
    }
  >();

  for (const row of rows) {
    if (!row || typeof row !== "object") continue;
    for (const [key, val] of Object.entries(row)) {
      let col = cols.get(key);
      if (!col) {
        col = {
          types: new Set(),
          nonNull: 0,
          nullCount: 0,
          distinctStrings: new Set(),
          tooManyStrings: false,
        };
        cols.set(key, col);
      }

      col.types.add(summarizeScalarType(val));
      if (val === null || val === undefined) {
        col.nullCount += 1;
      } else {
        col.nonNull += 1;
        if (typeof val === "number" && Number.isFinite(val)) {
          col.min = col.min === undefined ? val : Math.min(col.min, val);
          col.max = col.max === undefined ? val : Math.max(col.max, val);
        } else if (typeof val === "string" && !col.tooManyStrings && val.length <= 64) {
          col.distinctStrings.add(val);
          if (col.distinctStrings.size > 6) {
            col.tooManyStrings = true;
            col.distinctStrings.clear();
          }
        } else if (typeof val === "boolean" && !col.tooManyStrings) {
          col.distinctStrings.add(String(val));
        }
      }
    }
  }

  const out: Record<string, ColumnSummary> = {};
  for (const [key, col] of cols.entries()) {
    const summary: ColumnSummary = {
      types: Array.from(col.types).sort(),
      non_null: col.nonNull,
      null_count: col.nullCount,
    };
    if (col.min !== undefined) summary.min = col.min;
    if (col.max !== undefined) summary.max = col.max;
    if (!col.tooManyStrings && col.distinctStrings.size > 0 && col.distinctStrings.size <= 6) {
      summary.enum_values = Array.from(col.distinctStrings).sort();
    }
    out[key] = summary;
  }
  return out;
}

function isObjectRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function tryFoldOpenApi(doc: Record<string, unknown>): unknown | null {
  if (!(typeof doc.openapi === "string" || typeof doc.swagger === "string")) return null;
  if (!isObjectRecord(doc.paths)) return null;

  const info = isObjectRecord(doc.info) ? doc.info : {};
  const endpoints: string[] = [];
  const methods = new Set(["get", "post", "put", "patch", "delete", "options", "head"]);

  for (const [route, pathItem] of Object.entries(doc.paths)) {
    if (!isObjectRecord(pathItem)) continue;
    for (const [method, op] of Object.entries(pathItem)) {
      if (!methods.has(method.toLowerCase())) continue;
      const opRec = isObjectRecord(op) ? op : {};
      const label = opRec.operationId ?? opRec.summary ?? "";
      endpoints.push(`${method.toUpperCase()} ${route}${label ? ` — ${String(label)}` : ""}`);
    }
  }

  const schemasObj = isObjectRecord(doc.components)
    ? isObjectRecord(doc.components.schemas)
      ? doc.components.schemas
      : {}
    : isObjectRecord(doc.definitions)
      ? doc.definitions
      : {};

  const compactSchemas: Record<string, Record<string, string>> = {};
  for (const [name, def] of Object.entries(schemasObj).slice(0, 25)) {
    if (!isObjectRecord(def)) continue;
    const props = isObjectRecord(def.properties) ? def.properties : {};
    const fields: Record<string, string> = {};
    for (const [propName, propDef] of Object.entries(props).slice(0, 12)) {
      if (isObjectRecord(propDef)) {
        fields[propName] = String(propDef.type ?? (propDef.$ref ? "$ref" : "any"));
      }
    }
    compactSchemas[name] = fields;
  }

  return {
    _ctxguard_fold: "openapi_spec",
    title: info.title ?? "OpenAPI Spec",
    version: info.version ?? doc.openapi ?? doc.swagger,
    total_endpoints: endpoints.length,
    endpoints: endpoints.slice(0, 40),
    endpoints_omitted: Math.max(0, endpoints.length - 40),
    schemas_count: Object.keys(schemasObj).length,
    schemas: compactSchemas,
  };
}

function tryFoldGraphql(doc: Record<string, unknown>): unknown | null {
  const schemaRoot = isObjectRecord(doc.__schema)
    ? doc.__schema
    : isObjectRecord(doc.data) && isObjectRecord(doc.data.__schema)
      ? doc.data.__schema
      : null;
  if (!schemaRoot || !Array.isArray(schemaRoot.types)) return null;

  const customTypes: Record<string, string[]> = {};
  let omittedBuiltins = 0;

  for (const rawType of schemaRoot.types) {
    if (!isObjectRecord(rawType)) continue;
    const name = typeof rawType.name === "string" ? rawType.name : "";
    if (!name || name.startsWith("__")) {
      omittedBuiltins += 1;
      continue;
    }
    const kind = String(rawType.kind ?? "OBJECT");
    if (Array.isArray(rawType.fields)) {
      customTypes[`${name} (${kind})`] = rawType.fields
        .slice(0, 16)
        .filter(isObjectRecord)
        .map((f) => String(f.name ?? "?"));
    } else if (Array.isArray(rawType.enumValues)) {
      customTypes[`${name} (ENUM)`] = rawType.enumValues
        .slice(0, 12)
        .filter(isObjectRecord)
        .map((e) => String(e.name ?? "?"));
    }
  }

  return {
    _ctxguard_fold: "graphql_introspection",
    queryType: isObjectRecord(schemaRoot.queryType) ? schemaRoot.queryType.name : undefined,
    mutationType: isObjectRecord(schemaRoot.mutationType)
      ? schemaRoot.mutationType.name
      : undefined,
    omitted_builtin_types: omittedBuiltins,
    custom_types_count: Object.keys(customTypes).length,
    types: customTypes,
  };
}

const TABULAR_KEYS = ["rows", "data", "items", "records", "results"];

function looksScalarRow(row: Record<string, unknown>): boolean {
  const vals = Object.values(row);
  if (vals.length === 0) return false;
  let scalarCount = 0;
  for (const v of vals) {
    if (v === null || typeof v !== "object") scalarCount += 1;
  }
  return scalarCount > vals.length * 0.5;
}

function foldArrayPayload(arr: unknown[]): unknown | null {
  if (arr.length < 6) return null;
  const objRows = arr.filter(isObjectRecord);
  if (objRows.length < arr.length * 0.8) return null;
  if (!looksScalarRow(objRows[0])) return null;

  const sampleRows = objRows.slice(0, 3);
  return {
    _ctxguard_fold: "tabular_db_rows",
    total_rows: arr.length,
    sample_rows_kept: sampleRows.length,
    omitted_rows: arr.length - sampleRows.length,
    schema_stats: summarizeColumnRows(objRows),
    sample_rows: sampleRows,
  };
}

/**
 * Detects and folds OpenAPI specs, GraphQL introspection schemas, and large homogeneous DB/REST arrays
 * into typed schemas, column stats (nulls, min/max, enums), and N=3 sample rows.
 */
export function foldStructuredProtocol(parsed: unknown): SchemaFoldOutcome {
  if (Array.isArray(parsed)) {
    const folded = foldArrayPayload(parsed);
    if (folded) return { matched: true, kind: "tabular_db", result: folded };
    return { matched: false, kind: "none", result: parsed };
  }

  if (!isObjectRecord(parsed)) {
    return { matched: false, kind: "none", result: parsed };
  }

  const oa = tryFoldOpenApi(parsed);
  if (oa) return { matched: true, kind: "openapi", result: oa };

  const gql = tryFoldGraphql(parsed);
  if (gql) return { matched: true, kind: "graphql", result: gql };

  for (const key of TABULAR_KEYS) {
    const val = parsed[key];
    if (Array.isArray(val)) {
      const folded = foldArrayPayload(val);
      if (folded) {
        const clone: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(parsed)) {
          clone[k] = k === key ? folded : v;
        }
        return { matched: true, kind: "tabular_db", result: clone };
      }
    }
  }

  return { matched: false, kind: "none", result: parsed };
}
