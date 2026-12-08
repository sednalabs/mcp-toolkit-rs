//! Differential oracle for the existing DuckDB binding and candidate C API.
//! Only built in this temporary qualification workspace; the candidate's
//! independent dependency graph remains free of the legacy Arrow binding.
use duckdb::arrow::datatypes::DataType as DuckDataType;
use duckdb::types::Value as DuckValue;
use duckdb::Connection as Legacy;
use duckdb_native_migration::{Connection, Limits, Param};
use serde_json::{json, Value};

fn duckdb_arrow_type_to_logical_type(data_type: &DuckDataType) -> &'static str {
    match data_type {
        DuckDataType::Boolean => "boolean",
        DuckDataType::Int8
        | DuckDataType::Int16
        | DuckDataType::Int32
        | DuckDataType::Int64
        | DuckDataType::UInt8
        | DuckDataType::UInt16
        | DuckDataType::UInt32
        | DuckDataType::UInt64 => "integer",
        DuckDataType::Float16
        | DuckDataType::Float32
        | DuckDataType::Float64
        | DuckDataType::Decimal128(_, _)
        | DuckDataType::Decimal256(_, _) => "number",
        DuckDataType::Date32 | DuckDataType::Date64 => "date",
        DuckDataType::Timestamp(_, _) => "datetime",
        DuckDataType::Time32(_) | DuckDataType::Time64(_) => "time",
        DuckDataType::Binary | DuckDataType::LargeBinary | DuckDataType::FixedSizeBinary(_) => {
            "blob"
        }
        DuckDataType::List(_)
        | DuckDataType::LargeList(_)
        | DuckDataType::FixedSizeList(_, _)
        | DuckDataType::Struct(_)
        | DuckDataType::Map(_, _)
        | DuckDataType::Union(_, _)
        | DuckDataType::Dictionary(_, _) => "json",
        _ => "string",
    }
}

fn duck_value_to_json(value: DuckValue) -> Value {
    match value {
        DuckValue::Null => Value::Null,
        DuckValue::Boolean(raw) => Value::Bool(raw),
        DuckValue::TinyInt(raw) => json!(raw),
        DuckValue::SmallInt(raw) => json!(raw),
        DuckValue::Int(raw) => json!(raw),
        DuckValue::BigInt(raw) => json!(raw),
        DuckValue::HugeInt(raw) => Value::String(raw.to_string()),
        DuckValue::UHugeInt(raw) => Value::String(raw.to_string()),
        DuckValue::UTinyInt(raw) => json!(raw),
        DuckValue::USmallInt(raw) => json!(raw),
        DuckValue::UInt(raw) => json!(raw),
        DuckValue::UBigInt(raw) => json!(raw),
        DuckValue::Float(raw) => serde_json::Number::from_f64(raw as f64)
            .map(Value::Number)
            .unwrap_or_else(|| Value::String(raw.to_string())),
        DuckValue::Double(raw) => serde_json::Number::from_f64(raw)
            .map(Value::Number)
            .unwrap_or_else(|| Value::String(raw.to_string())),
        DuckValue::Decimal(raw) => Value::String(raw.to_string()),
        DuckValue::Timestamp(_, raw) => json!(raw),
        DuckValue::Text(raw) => Value::String(raw),
        DuckValue::Blob(raw) => Value::String(format!("0x{}", bytes_to_hex(&raw))),
        DuckValue::Date32(raw) => json!(raw),
        DuckValue::Time64(_, raw) => json!(raw),
        DuckValue::Interval {
            months,
            days,
            nanos,
        } => json!({
            "months": months,
            "days": days,
            "nanos": nanos
        }),
        DuckValue::List(raw) | DuckValue::Array(raw) => {
            Value::Array(raw.into_iter().map(duck_value_to_json).collect())
        }
        DuckValue::Struct(raw) => Value::Object(
            raw.iter()
                .map(|(key, value)| (key.clone(), duck_value_to_json(value.clone())))
                .collect(),
        ),
        DuckValue::Map(raw) => Value::Array(
            raw.iter()
                .map(|(key, value)| {
                    json!({
                        "key": duck_value_to_json(key.clone()),
                        "value": duck_value_to_json(value.clone()),
                    })
                })
                .collect(),
        ),
        DuckValue::Union(raw) => duck_value_to_json(*raw),
        DuckValue::Enum(raw) => Value::String(raw),
        // DuckDB made `Value` non-exhaustive in a semver-compatible release.
        // Permit the declared minimum version, where this arm is unreachable.
        #[allow(unreachable_patterns)]
        other => Value::String(format!("{other:?}")),
    }
}

fn bytes_to_hex(raw: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(raw.len() * 2);
    for byte in raw {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

const LIMITS: Limits = Limits {
    rows: 5000,
    values: 100000,
    bytes: 1000000,
};

fn compare(old: &Legacy, new: &mut Connection, sql: &str) {
    let mut stmt = old.prepare(sql).expect("legacy prepare");
    let mut rows = stmt.query([]).expect("legacy query");
    let meta = rows.as_ref().expect("legacy metadata");
    let names = meta.column_names();
    let types = (0..names.len())
        .map(|i| duckdb_arrow_type_to_logical_type(&meta.column_type(i)))
        .collect::<Vec<_>>();
    let mut expected = Vec::new();
    while let Some(row) = rows.next().expect("legacy row") {
        expected.push(
            (0..names.len())
                .map(|i| duck_value_to_json(DuckValue::from(row.get_ref(i).expect("legacy value"))))
                .collect::<Vec<_>>(),
        );
    }
    let actual = new.prepare(sql).expect("native prepare").query(&[], LIMITS).expect("native query");
    assert_eq!(actual.columns.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), names.iter().map(String::as_str).collect::<Vec<_>>(), "{sql}: names");
    assert_eq!(actual.columns.iter().map(|c| c.logical_type).collect::<Vec<_>>(), types, "{sql}: types");
    assert_eq!(actual.rows, expected, "{sql}: values");
}

#[test]
fn bidirectional_storage_and_projection() {
    let dir = tempfile::tempdir().expect("database root");
    let path = dir.path().join("legacy.duckdb");
    {
        let old = Legacy::open(&path).expect("legacy open");
        old.execute_batch("CREATE TABLE t (i BIGINT, s VARCHAR, b BLOB, d DOUBLE); INSERT INTO t VALUES (1, 'old', from_hex('00FF'), 1.5);").expect("legacy write");
    }
    {
        let mut new = Connection::open(Some(&path)).expect("native open of legacy file");
        let read = new.prepare("SELECT * FROM t").unwrap().query(&[], LIMITS).unwrap();
        assert_eq!(read.rows, vec![vec![json!(1), json!("old"), json!("0x00ff"), json!(1.5)]]);
        new.execute_batch("BEGIN TRANSACTION;").unwrap();
        new.prepare("INSERT INTO t VALUES (?, ?, ?, ?)").unwrap().execute(&[Param::I64(2), Param::Text("new"), Param::Blob(&[0, 42]), Param::F64(-2.5)]).unwrap();
        new.execute_batch("COMMIT;").unwrap();
    }
    let old = Legacy::open(&path).expect("legacy reopen of native-written file");
    assert_eq!(old.query_row("SELECT count(*) FROM t", [], |r| r.get::<_, i64>(0)).unwrap(), 2);
    assert_eq!(old.query_row("SELECT s FROM t WHERE i=2", [], |r| r.get::<_, String>(0)).unwrap(), "new");
    drop(old);
    dir.close().expect("all database resources released");
}

// Separate cases ensure a single incompatibility cannot hide the other results.
fn compare_in_memory(sql: &str) {
    let old = Legacy::open_in_memory().expect("legacy open");
    let mut new = Connection::open(None).expect("native open");
    compare(&old, &mut new, sql);
}

#[test]
fn scalar_projection() {
    compare_in_memory("SELECT true AS b, -123::BIGINT AS i, 18446744073709551615::UBIGINT AS u, 1.25::DOUBLE AS d, 'text' AS s, from_hex('00FF') AS blob, NULL::INTEGER AS n");
}

#[test]
fn uuid_projection() {
    compare_in_memory("SELECT '01234567-89AB-CDEF-0123-456789ABCDEF'::UUID AS u, NULL::UUID AS n, 'ffffffff-ffff-ffff-ffff-ffffffffffff'::UUID AS max_u");
    compare_in_memory("SELECT {'u': ['00000000-0000-0000-0000-000000000000'::UUID, NULL, 'ffffffff-ffff-ffff-ffff-ffffffffffff'::UUID]} AS nested FROM range(3)");
}

#[test]
fn time_tz_projection() {
    compare_in_memory("SELECT '12:34:56.123456+02:30'::TIMETZ AS a, '12:34:56.123456-05:00'::TIMETZ AS b, NULL::TIMETZ AS n");
    compare_in_memory("SELECT {'t': ['00:00:00.000001+00:00'::TIMETZ, NULL, '23:59:59.999999-05:00'::TIMETZ]} AS nested FROM range(3)");
}

#[test]
fn bit_projection() {
    compare_in_memory("SELECT '10101'::BIT AS b, '0000000011111111'::BIT AS wide, NULL::BIT AS n");
    compare_in_memory("SELECT {'b': ['10101'::BIT, NULL, '0000000011111111'::BIT]} AS nested FROM range(3)");
}

#[test]
fn bignum_projection() {
    compare_in_memory("SELECT '12345678901234567890123456789012345678901234567890'::BIGNUM AS b, '-12345678901234567890123456789012345678901234567890'::BIGNUM AS neg, '0'::BIGNUM AS zero, NULL::BIGNUM AS n");
    compare_in_memory("SELECT {'b': ['12345678901234567890123456789012345678901234567890'::BIGNUM, NULL, '-12345678901234567890123456789012345678901234567890'::BIGNUM]} AS nested FROM range(3)");
}

#[test]
fn temporal_projection() {
    compare_in_memory("SELECT DATE '1970-01-02' AS day, TIME '00:00:00.000001' AS tm, TIMESTAMP '1970-01-01 00:00:00.000001' AS ts, INTERVAL '1 month 2 days 3 microseconds' AS duration");
}

#[test]
fn exact_number_projection() {
    compare_in_memory("SELECT 1234.5600::DECIMAL(18,4) AS d, 170141183460469231731687303715884105727::HUGEINT AS h");
}

#[test]
fn nested_projection() {
    compare_in_memory("SELECT {'a': [1, NULL, 3], 'b': 'hello'} AS nested, [1, NULL]::INTEGER[2] AS arr, MAP {'x': 5, 'y': NULL} AS m");
}

#[test]
fn multichunk_projection() {
    compare_in_memory("SELECT 42 AS c, {'a': [1, NULL, 3]} AS nested, i % 3 AS k FROM range(4100) t(i) WHERE i % 2 = 1 ORDER BY i");
}

#[test]
fn empty_projection() {
    compare_in_memory("SELECT 1 AS x WHERE false");
}

#[test]
fn session_memory_setting_matches_existing_backend() {
    let root = tempfile::tempdir().expect("database root");
    let old = Legacy::open(root.path().join("old.duckdb")).expect("legacy session");
    old.execute_batch("PRAGMA memory_limit='64MB';")
        .expect("legacy memory limit");
    let mut new = Connection::open_session(&root.path().join("new.duckdb"), 64)
        .expect("native session");
    compare(&old, &mut new, "SELECT current_setting('memory_limit') AS memory_limit");
    // The application consumes schema introspection, a count and a paginated result.
    let sql = "CREATE TABLE t (i BIGINT NOT NULL, s VARCHAR); INSERT INTO t VALUES (1, 'first'), (2, NULL);";
    old.execute_batch(sql).expect("legacy fixture");
    new.execute_batch(sql).expect("native fixture");
    compare(&old, &mut new, "PRAGMA table_info('t')");
    compare(&old, &mut new, "SELECT COUNT(*) AS row_count_total FROM (SELECT i,s FROM t) AS scratchpad_query");
    compare(&old, &mut new, "SELECT * FROM (SELECT i,s FROM t ORDER BY i) AS scratchpad_query LIMIT 1 OFFSET 1");
    drop(old);
    drop(new);
    root.close().expect("session resources released");
}

#[test]
fn negative_temporal_and_duplicate_alias_projection() {
    compare_in_memory("SELECT DATE '1969-12-31' AS d, TIMESTAMP '1969-12-31 23:59:59.999999' AS d, 42 AS d");
}

#[test]
fn nonfinite_float_projection() {
    compare_in_memory("SELECT 'NaN'::FLOAT AS n, 'Infinity'::DOUBLE AS p, '-Infinity'::DOUBLE AS m");
}

#[test]
fn union_projection() {
    compare_in_memory("SELECT CASE WHEN i % 3 = 0 THEN union_value(n := 42)::UNION(n INTEGER, s VARCHAR) WHEN i % 3 = 1 THEN union_value(s := 'text')::UNION(n INTEGER, s VARCHAR) ELSE NULL::UNION(n INTEGER, s VARCHAR) END AS u FROM range(4100) t(i) ORDER BY i");
}

#[test]
fn nested_union_projection() {
    compare_in_memory("SELECT {'u': union_value(n := [1, NULL, 3])::UNION(n INTEGER[], s VARCHAR)} AS nested FROM range(8)");
}
