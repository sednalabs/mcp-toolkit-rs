//! Candidate row-oriented DuckDB adapter, retaining the currently locked engine.
//!
//! This adapter is internal to the scratchpad engine, not a new MCP tool.
//! SQL admission, tenant isolation, resource settings and deadlines remain the
//! scratchpad manager's responsibility. Do not expose this module directly to callers.
//! All engine handles are owned and destroyed here; foreign values are copied
//! into bounded owned Rust values before a chunk is released.

use libduckdb_sys as ffi;
use serde_json::{json, Map, Value};
use std::{
    cell::Cell,
    ffi::{CStr, CString},
    marker::PhantomData,
    path::Path,
    ptr,
    sync::Arc,
};

type Result<T> = std::result::Result<T, &'static str>;

// DuckDB 1.5.6's C API does not catch C++ exceptions in all vector
// allocation/copy functions. Do not let a foreign exception cross a Rust
// frame: the bundled-header C++ boundary converts those failures to null
// or a zero status without exposing engine error text.
unsafe extern "C" {
    fn sedna_duckdb_open(
        path: *const std::ffi::c_char,
        out: *mut ffi::duckdb_database,
    ) -> ffi::duckdb_state;
    fn sedna_duckdb_prepare(
        connection: ffi::duckdb_connection,
        query: *const std::ffi::c_char,
        out: *mut ffi::duckdb_prepared_statement,
    ) -> ffi::duckdb_state;
    #[cfg(test)]
    fn sedna_duckdb_prepare_failure_probe(connection: ffi::duckdb_connection) -> std::ffi::c_int;
    fn sedna_duckdb_column_type(vector: ffi::duckdb_vector) -> ffi::duckdb_logical_type;
    fn sedna_duckdb_is_flat(vector: ffi::duckdb_vector) -> std::ffi::c_int;
    fn sedna_duckdb_time_tz_micros(
        vector: ffi::duckdb_vector,
        row: ffi::idx_t,
        len: ffi::idx_t,
        out: *mut i64,
    ) -> std::ffi::c_int;
    fn sedna_duckdb_format_uuid(
        vector: ffi::duckdb_vector,
        row: ffi::idx_t,
        len: ffi::idx_t,
        out: *mut std::ffi::c_char,
        out_len: ffi::idx_t,
    ) -> std::ffi::c_int;
    fn sedna_duckdb_fetch_chunk(
        result: ffi::duckdb_result,
        chunk: *mut ffi::duckdb_data_chunk,
    ) -> std::ffi::c_int;
    fn sedna_duckdb_struct_name(
        ty: ffi::duckdb_logical_type,
        index: ffi::idx_t,
    ) -> *mut std::ffi::c_char;
    fn sedna_duckdb_enum_value(
        ty: ffi::duckdb_logical_type,
        index: ffi::idx_t,
    ) -> *mut std::ffi::c_char;
    fn sedna_duckdb_bind_null(
        stmt: ffi::duckdb_prepared_statement,
        index: ffi::idx_t,
    ) -> ffi::duckdb_state;
    fn sedna_duckdb_bind_boolean(
        stmt: ffi::duckdb_prepared_statement,
        index: ffi::idx_t,
        value: bool,
    ) -> ffi::duckdb_state;
    fn sedna_duckdb_bind_int64(
        stmt: ffi::duckdb_prepared_statement,
        index: ffi::idx_t,
        value: i64,
    ) -> ffi::duckdb_state;
    fn sedna_duckdb_bind_uint64(
        stmt: ffi::duckdb_prepared_statement,
        index: ffi::idx_t,
        value: u64,
    ) -> ffi::duckdb_state;
    fn sedna_duckdb_bind_double(
        stmt: ffi::duckdb_prepared_statement,
        index: ffi::idx_t,
        value: f64,
    ) -> ffi::duckdb_state;
    fn sedna_duckdb_bind_varchar_length(
        stmt: ffi::duckdb_prepared_statement,
        index: ffi::idx_t,
        value: *const std::ffi::c_char,
        len: ffi::idx_t,
    ) -> ffi::duckdb_state;
    fn sedna_duckdb_bind_blob(
        stmt: ffi::duckdb_prepared_statement,
        index: ffi::idx_t,
        value: *const std::ffi::c_void,
        len: ffi::idx_t,
    ) -> ffi::duckdb_state;
    fn sedna_duckdb_execute_prepared(
        stmt: ffi::duckdb_prepared_statement,
        result: *mut ffi::duckdb_result,
    ) -> ffi::duckdb_state;
    #[cfg(test)]
    fn sedna_duckdb_boundary_probe() -> std::ffi::c_int;
}

struct Inner {
    db: ffi::duckdb_database,
    conn: ffi::duckdb_connection,
}

// SAFETY: The only query owner is Connection, whose methods require &mut self
// and which is not Sync. Other Arc holders may only call duckdb_interrupt,
// the native API intended for cross-thread cancellation. The Arc prevents
// disconnect/close until all query and interrupt owners have gone away.
unsafe impl Send for Inner {}
unsafe impl Sync for Inner {}

impl Drop for Inner {
    fn drop(&mut self) {
        // SAFETY: These handles are uniquely being destroyed by the last Arc.
        unsafe {
            if !self.conn.is_null() {
                ffi::duckdb_disconnect(&mut self.conn);
            }
            if !self.db.is_null() {
                ffi::duckdb_close(&mut self.db);
            }
        }
    }
}

pub struct Connection {
    inner: Arc<Inner>,
    _not_sync: PhantomData<Cell<()>>,
}

#[derive(Clone)]
pub struct InterruptHandle(Arc<Inner>);

impl InterruptHandle {
    pub fn interrupt(&self) {
        // SAFETY: Arc owns the live connection; this is the C API cancellation operation.
        unsafe { ffi::duckdb_interrupt(self.0.conn) }
    }
}

#[derive(Clone, Copy)]
pub enum Param<'a> {
    Null,
    Bool(bool),
    I64(i64),
    U64(u64),
    F64(f64),
    Text(&'a str),
    Blob(&'a [u8]),
}

#[derive(Debug, PartialEq)]
pub struct Column {
    pub name: String,
    pub logical_type: &'static str,
}

#[derive(Debug, PartialEq)]
pub struct Rows {
    pub columns: Vec<Column>,
    pub rows: Vec<Vec<Value>>,
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub rows: usize,
    pub values: usize,
    pub bytes: usize,
}

struct Budget {
    values: usize,
    bytes: usize,
}

impl Budget {
    fn value(&mut self) -> Result<()> {
        self.values = self.values.checked_sub(1).ok_or("value budget exceeded")?;
        Ok(())
    }

    fn bytes(&mut self, size: usize) -> Result<()> {
        self.bytes = self.bytes.checked_sub(size).ok_or("byte budget exceeded")?;
        Ok(())
    }
}

fn success(state: ffi::duckdb_state) -> Result<()> {
    if state == ffi::DuckDBSuccess {
        Ok(())
    } else {
        // Native error strings may contain SQL or data. Do not expose them here.
        Err("DuckDB operation failed")
    }
}

impl Connection {
    pub fn open(path: Option<&Path>) -> Result<Self> {
        let path = path
            .map(|p| {
                CString::new(p.to_str().ok_or("non-UTF8 database path")?)
                    .map_err(|_| "NUL in database path")
            })
            .transpose()?;
        let mut inner = Inner {
            db: ptr::null_mut(),
            conn: ptr::null_mut(),
        };
        // SAFETY: Valid optional C string; output handles start null and are
        // owned by inner even on partial failure.
        unsafe {
            success(sedna_duckdb_open(
                path.as_ref().map_or(ptr::null(), |p| p.as_ptr()),
                &mut inner.db,
            ))?;
            success(ffi::duckdb_connect(inner.db, &mut inner.conn))?;
        }
        Ok(Self {
            inner: Arc::new(inner),
            _not_sync: PhantomData,
        })
    }

    /// Opens a scratchpad database and applies its existing memory limit before use.
    ///
    /// # Errors
    /// Rejects a zero memory limit, a failed database open, or a failed pragma.
    /// # Security
    /// The limit is an operator-supplied integer, not caller SQL. SQL admission
    /// and session ownership remain outside the native adapter.
    pub fn open_session(path: &Path, max_memory_mb: usize) -> Result<Self> {
        if max_memory_mb == 0 {
            return Err("memory limit must be greater than zero");
        }
        let mut conn = Self::open(Some(path))?;
        conn.execute_batch(&format!("PRAGMA memory_limit='{max_memory_mb}MB';"))?;
        Ok(conn)
    }

    pub fn interrupt_handle(&self) -> InterruptHandle {
        InterruptHandle(Arc::clone(&self.inner))
    }

    pub fn execute_batch(&mut self, sql: &str) -> Result<()> {
        let sql = CString::new(sql).map_err(|_| "NUL in SQL")?;
        let mut result = NativeResult::new();
        // SAFETY: Exclusive live connection and valid SQL and result out pointer.
        unsafe {
            success(ffi::duckdb_query(
                self.inner.conn,
                sql.as_ptr(),
                &mut result.0,
            ))
        }
    }

    pub fn prepare(&mut self, sql: &str) -> Result<Statement<'_>> {
        let sql = CString::new(sql).map_err(|_| "NUL in SQL")?;
        let mut stmt = Statement {
            handle: ptr::null_mut(),
            _connection: PhantomData,
        };
        // SAFETY: The prepared handle borrows the exclusive connection for its lifetime.
        unsafe {
            success(sedna_duckdb_prepare(
                self.inner.conn,
                sql.as_ptr(),
                &mut stmt.handle,
            ))?;
        }
        Ok(stmt)
    }
}

pub struct Statement<'a> {
    handle: ffi::duckdb_prepared_statement,
    _connection: PhantomData<&'a mut Connection>,
}

impl Drop for Statement<'_> {
    fn drop(&mut self) {
        // SAFETY: This statement uniquely owns the prepared handle.
        unsafe {
            if !self.handle.is_null() {
                ffi::duckdb_destroy_prepare(&mut self.handle);
            }
        }
    }
}

impl Statement<'_> {
    fn run(&mut self, params: &[Param<'_>]) -> Result<NativeResult> {
        let mut result = NativeResult::new();
        // SAFETY: Live, exclusively borrowed prepared statement; bind indices
        // are checked against the native count. Length-bearing buffers live
        // throughout each bind call, which copies their contents.
        unsafe {
            success(ffi::duckdb_clear_bindings(self.handle))?;
            if ffi::duckdb_nparams(self.handle) != params.len() as ffi::idx_t {
                return Err("parameter count mismatch");
            }
            for (i, param) in params.iter().enumerate() {
                let n = (i + 1) as ffi::idx_t;
                success(match *param {
                    Param::Null => sedna_duckdb_bind_null(self.handle, n),
                    Param::Bool(v) => sedna_duckdb_bind_boolean(self.handle, n, v),
                    Param::I64(v) => sedna_duckdb_bind_int64(self.handle, n, v),
                    Param::U64(v) => sedna_duckdb_bind_uint64(self.handle, n, v),
                    Param::F64(v) => sedna_duckdb_bind_double(self.handle, n, v),
                    Param::Text(v) => sedna_duckdb_bind_varchar_length(
                        self.handle,
                        n,
                        v.as_ptr().cast(),
                        v.len() as ffi::idx_t,
                    ),
                    Param::Blob(v) => sedna_duckdb_bind_blob(
                        self.handle,
                        n,
                        v.as_ptr().cast(),
                        v.len() as ffi::idx_t,
                    ),
                })?;
            }
            success(sedna_duckdb_execute_prepared(self.handle, &mut result.0))?;
        }
        Ok(result)
    }

    pub fn execute(&mut self, params: &[Param<'_>]) -> Result<()> {
        self.run(params).map(|_| ())
    }

    pub fn query(&mut self, params: &[Param<'_>], limits: Limits) -> Result<Rows> {
        self.run(params)?.rows(limits)
    }
}

struct NativeResult(ffi::duckdb_result);

impl NativeResult {
    fn new() -> Self {
        // SAFETY: DuckDB's result is a C out-parameter with nullable pointers
        // and integer fields; an all-zero initial state is valid for destruction.
        Self(unsafe { std::mem::zeroed() })
    }

    fn rows(&mut self, limits: Limits) -> Result<Rows> {
        let mut budget = Budget {
            values: limits.values,
            bytes: limits.bytes,
        };
        let mut output = Rows {
            columns: Vec::new(),
            rows: Vec::new(),
        };
        // SAFETY: The result was successfully executed. Each chunk is owned
        // until all borrowed vectors have been decoded; no pointer escapes.
        unsafe {
            let columns = ffi::duckdb_column_count(&mut self.0);
            for i in 0..columns {
                budget.value()?;
                let name = ffi::duckdb_column_name(&mut self.0, i);
                if name.is_null() {
                    return Err("missing column name");
                }
                let name = CStr::from_ptr(name)
                    .to_str()
                    .map_err(|_| "invalid column name")?;
                budget.bytes(name.len())?;
                let ty = ffi::duckdb_column_type(&mut self.0, i);
                output.columns.push(Column {
                    name: name.to_owned(),
                    logical_type: type_label(ty),
                });
            }
            loop {
                let mut chunk = Chunk(ptr::null_mut());
                if sedna_duckdb_fetch_chunk(self.0, &mut chunk.0) != 1 {
                    return Err("DuckDB fetch failed");
                }
                if chunk.0.is_null() {
                    if !ffi::duckdb_result_error(&mut self.0).is_null() {
                        return Err("DuckDB fetch failed");
                    }
                    break;
                }
                let size = ffi::duckdb_data_chunk_get_size(chunk.0);
                if ffi::duckdb_data_chunk_get_column_count(chunk.0) != columns {
                    return Err("inconsistent column count");
                }
                // The pinned engine's Fetch() normalizes result vectors.
                // read_cell independently checks physical representation
                // before reading a vector or any of its nested children.
                if size == 0 {
                    continue;
                }
                if size > limits.rows.saturating_sub(output.rows.len()) as ffi::idx_t {
                    return Err("row budget exceeded");
                }
                let row_count = usize::try_from(size).map_err(|_| "row count overflow")?;
                let column_count = usize::try_from(columns).map_err(|_| "column count overflow")?;
                // Charge at least one value per row and one per cell before
                // allocating Rust row storage.
                let minimum = column_count
                    .checked_add(1)
                    .and_then(|width| width.checked_mul(row_count))
                    .ok_or("value budget exceeded")?;
                if minimum > budget.values {
                    return Err("value budget exceeded");
                }
                budget.values -= row_count;
                let mut projected = Vec::new();
                projected.resize_with(row_count, Vec::new);
                // Read only borrowed engine buffers. In particular, do not
                // duplicate strings or recursively expand a nested vector
                // before the output value/byte budget is charged.
                for col in 0..columns {
                    let source = ffi::duckdb_data_chunk_get_vector(chunk.0, col);
                    for (row, values) in projected.iter_mut().enumerate() {
                        values.push(read_cell(source, row as ffi::idx_t, size, &mut budget, 0)?);
                    }
                }
                output.rows.extend(projected);
            }
        }
        Ok(output)
    }
}

impl Drop for NativeResult {
    fn drop(&mut self) {
        // SAFETY: The initialized out-parameter is owned exclusively here.
        unsafe { ffi::duckdb_destroy_result(&mut self.0) }
    }
}

struct Chunk(ffi::duckdb_data_chunk);
impl Drop for Chunk {
    fn drop(&mut self) {
        // SAFETY: This wrapper owns the chunk returned by duckdb_fetch_chunk.
        unsafe {
            if !self.0.is_null() {
                ffi::duckdb_destroy_data_chunk(&mut self.0);
            }
        }
    }
}

struct LogicalType(ffi::duckdb_logical_type);
impl Drop for LogicalType {
    fn drop(&mut self) {
        // SAFETY: Vector logical type descriptors are caller-owned.
        unsafe {
            if !self.0.is_null() {
                ffi::duckdb_destroy_logical_type(&mut self.0);
            }
        }
    }
}

struct NativeString(*mut std::ffi::c_char);
impl Drop for NativeString {
    fn drop(&mut self) {
        // SAFETY: Only caller-owned strings allocated by DuckDB enter this wrapper.
        unsafe { ffi::duckdb_free(self.0.cast()) }
    }
}
impl NativeString {
    fn copy(&self, budget: &mut Budget) -> Result<String> {
        if self.0.is_null() {
            return Err("missing native string");
        }
        // SAFETY: Owns a native NUL-terminated string until drop.
        let value = unsafe { CStr::from_ptr(self.0) }
            .to_str()
            .map_err(|_| "invalid native string")?;
        budget.bytes(value.len())?;
        Ok(value.to_owned())
    }
}

use ffi::{
    DUCKDB_TYPE_DUCKDB_TYPE_ARRAY as ARRAY, DUCKDB_TYPE_DUCKDB_TYPE_BIGINT as BIGINT,
    DUCKDB_TYPE_DUCKDB_TYPE_BIGNUM as BIGNUM, DUCKDB_TYPE_DUCKDB_TYPE_BIT as BIT,
    DUCKDB_TYPE_DUCKDB_TYPE_BLOB as BLOB,
    DUCKDB_TYPE_DUCKDB_TYPE_BOOLEAN as BOOLEAN, DUCKDB_TYPE_DUCKDB_TYPE_DATE as DATE,
    DUCKDB_TYPE_DUCKDB_TYPE_DECIMAL as DECIMAL, DUCKDB_TYPE_DUCKDB_TYPE_DOUBLE as DOUBLE,
    DUCKDB_TYPE_DUCKDB_TYPE_ENUM as ENUM, DUCKDB_TYPE_DUCKDB_TYPE_FLOAT as FLOAT,
    DUCKDB_TYPE_DUCKDB_TYPE_HUGEINT as HUGEINT, DUCKDB_TYPE_DUCKDB_TYPE_INTEGER as INTEGER,
    DUCKDB_TYPE_DUCKDB_TYPE_INTERVAL as INTERVAL, DUCKDB_TYPE_DUCKDB_TYPE_LIST as LIST,
    DUCKDB_TYPE_DUCKDB_TYPE_MAP as MAP, DUCKDB_TYPE_DUCKDB_TYPE_SMALLINT as SMALLINT,
    DUCKDB_TYPE_DUCKDB_TYPE_SQLNULL as SQLNULL, DUCKDB_TYPE_DUCKDB_TYPE_STRUCT as STRUCT,
    DUCKDB_TYPE_DUCKDB_TYPE_TIME as TIME, DUCKDB_TYPE_DUCKDB_TYPE_TIMESTAMP as TIMESTAMP,
    DUCKDB_TYPE_DUCKDB_TYPE_TIMESTAMP_MS as TIMESTAMP_MS,
    DUCKDB_TYPE_DUCKDB_TYPE_TIMESTAMP_NS as TIMESTAMP_NS,
    DUCKDB_TYPE_DUCKDB_TYPE_TIMESTAMP_S as TIMESTAMP_S,
    DUCKDB_TYPE_DUCKDB_TYPE_TIMESTAMP_TZ as TIMESTAMP_TZ,
    DUCKDB_TYPE_DUCKDB_TYPE_TIME_NS as TIME_NS, DUCKDB_TYPE_DUCKDB_TYPE_TIME_TZ as TIME_TZ,
    DUCKDB_TYPE_DUCKDB_TYPE_TINYINT as TINYINT, DUCKDB_TYPE_DUCKDB_TYPE_UBIGINT as UBIGINT,
    DUCKDB_TYPE_DUCKDB_TYPE_UHUGEINT as UHUGEINT, DUCKDB_TYPE_DUCKDB_TYPE_UINTEGER as UINTEGER,
    DUCKDB_TYPE_DUCKDB_TYPE_UNION as UNION, DUCKDB_TYPE_DUCKDB_TYPE_USMALLINT as USMALLINT,
    DUCKDB_TYPE_DUCKDB_TYPE_UTINYINT as UTINYINT, DUCKDB_TYPE_DUCKDB_TYPE_VARCHAR as VARCHAR,
};

fn type_label(ty: ffi::duckdb_type) -> &'static str {
    match ty {
        BOOLEAN => "boolean",
        TINYINT | SMALLINT | INTEGER | BIGINT | UTINYINT | USMALLINT | UINTEGER | UBIGINT => {
            "integer"
        }
        FLOAT | DOUBLE | DECIMAL | HUGEINT | UHUGEINT => "number",
        DATE => "date",
        TIMESTAMP | TIMESTAMP_MS | TIMESTAMP_NS | TIMESTAMP_S | TIMESTAMP_TZ => "datetime",
        TIME | TIME_NS | TIME_TZ => "time",
        BLOB | BIT | BIGNUM => "blob",
        LIST | ARRAY | STRUCT | MAP | ENUM | UNION => "json",
        _ => "string",
    }
}

fn huge(v: ffi::duckdb_hugeint) -> i128 {
    (i128::from(v.upper) << 64) | i128::from(v.lower)
}

fn uhuge(v: ffi::duckdb_uhugeint) -> u128 {
    (u128::from(v.upper) << 64) | u128::from(v.lower)
}

fn decimal(raw: i128, scale: u8) -> String {
    let mut digits = raw.unsigned_abs().to_string();
    let scale = usize::from(scale);
    if scale != 0 {
        if digits.len() <= scale {
            digits = format!("{:0>width$}", digits, width = scale + 1);
        }
        digits.insert(digits.len() - scale, '.');
    }
    if raw.is_negative() {
        digits.insert(0, '-');
    }
    digits
}

fn float(v: f64) -> Value {
    serde_json::Number::from_f64(v)
        .map(Value::Number)
        .unwrap_or_else(|| Value::String(v.to_string()))
}

// SAFETY contract: v is a live native flat vector of the requested physical
// type T, row < its logical length; the caller holds its owning chunk.
unsafe fn scalar<T: Copy>(v: ffi::duckdb_vector, row: ffi::idx_t) -> Result<T> {
    let data = unsafe { ffi::duckdb_vector_get_data(v) }.cast::<T>();
    let row = usize::try_from(row).map_err(|_| "row index overflow")?;
    if data.is_null() || row > (isize::MAX as usize) / std::mem::size_of::<T>() {
        return Err("invalid native vector data");
    }
    // SAFETY: The caller supplies the physical type and in-bounds index.
    Ok(unsafe { ptr::read(data.add(row)) })
}

// SAFETY contract: vector belongs to the currently held result chunk;
// len is the exact chunk or nested child length. Every recursive child
// access is checked against the native list bounds or fixed array extent.
unsafe fn read_cell(
    v: ffi::duckdb_vector,
    row: ffi::idx_t,
    len: ffi::idx_t,
    budget: &mut Budget,
    depth: u8,
) -> Result<Value> {
    budget.value()?;
    if v.is_null() || row >= len || depth > 32 {
        return Err("invalid vector bounds or nesting");
    }
    // The public C API does not distinguish a missing validity mask from
    // a non-flat representation. Check the actual pinned-engine vector
    // type before accessing either the mask or any raw data. This also
    // guards each reachable nested child, not just the chunk's root.
    // SAFETY: Live vector borrowed from the owned result chunk.
    unsafe {
        if sedna_duckdb_is_flat(v) != 1 {
            return Err("non-flat fetched vector");
        }
        let mask = ffi::duckdb_vector_get_validity(v);
        if !mask.is_null() && !ffi::duckdb_validity_row_is_valid(mask, row) {
            return Ok(Value::Null);
        }
        let ty = LogicalType(sedna_duckdb_column_type(v));
        if ty.0.is_null() {
            return Err("missing vector type");
        }
        let kind = ffi::duckdb_get_type_id(ty.0);
        Ok(match kind {
            SQLNULL => Value::Null,
            BOOLEAN => match scalar::<u8>(v, row)? {
                0 => Value::Bool(false),
                1 => Value::Bool(true),
                _ => return Err("invalid native boolean"),
            },
            TINYINT => json!(scalar::<i8>(v, row)?),
            SMALLINT => json!(scalar::<i16>(v, row)?),
            INTEGER => json!(scalar::<i32>(v, row)?),
            BIGINT => json!(scalar::<i64>(v, row)?),
            UTINYINT => json!(scalar::<u8>(v, row)?),
            USMALLINT => json!(scalar::<u16>(v, row)?),
            UINTEGER => json!(scalar::<u32>(v, row)?),
            UBIGINT => json!(scalar::<u64>(v, row)?),
            HUGEINT => json!(huge(scalar::<ffi::duckdb_hugeint>(v, row)?).to_string()),
            UHUGEINT => json!(uhuge(scalar::<ffi::duckdb_uhugeint>(v, row)?).to_string()),
            FLOAT => float(f64::from(scalar::<f32>(v, row)?)),
            DOUBLE => float(scalar::<f64>(v, row)?),
            DECIMAL => {
                let raw = match ffi::duckdb_decimal_internal_type(ty.0) {
                    SMALLINT => i128::from(scalar::<i16>(v, row)?),
                    INTEGER => i128::from(scalar::<i32>(v, row)?),
                    BIGINT => i128::from(scalar::<i64>(v, row)?),
                    HUGEINT => huge(scalar::<ffi::duckdb_hugeint>(v, row)?),
                    _ => return Err("unknown decimal storage"),
                };
                json!(decimal(raw, ffi::duckdb_decimal_scale(ty.0)))
            }
            DATE => json!(scalar::<ffi::duckdb_date>(v, row)?.days),
            TIME => json!(scalar::<ffi::duckdb_time>(v, row)?.micros),
            TIME_NS => json!(scalar::<ffi::duckdb_time_ns>(v, row)?.nanos),
            TIME_TZ => {
                // Match the legacy non-lossless Arrow Time64 projection:
                // local wall-clock microseconds, not a UTC-adjusted value.
                let mut micros = 0_i64;
                if sedna_duckdb_time_tz_micros(v, row, len, &mut micros) != 1 {
                    return Err("invalid native time with time zone");
                }
                json!(micros)
            }
            TIMESTAMP | TIMESTAMP_TZ => json!(scalar::<ffi::duckdb_timestamp>(v, row)?.micros),
            TIMESTAMP_S => json!(scalar::<ffi::duckdb_timestamp_s>(v, row)?.seconds),
            TIMESTAMP_MS => json!(scalar::<ffi::duckdb_timestamp_ms>(v, row)?.millis),
            TIMESTAMP_NS => json!(scalar::<ffi::duckdb_timestamp_ns>(v, row)?.nanos),
            INTERVAL => {
                let raw = scalar::<ffi::duckdb_interval>(v, row)?;
                json!({"months":raw.months,"days":raw.days,
                    "nanos":raw.micros.checked_mul(1000).ok_or("interval overflow")?})
            }
            // Legacy Arrow BIT and BIGNUM export their raw binary bytes.
            VARCHAR | BLOB | BIT | BIGNUM => {
                let mut raw = scalar::<ffi::duckdb_string_t>(v, row)?;
                let n = ffi::duckdb_string_t_length(raw) as usize;
                let p = ffi::duckdb_string_t_data(&mut raw);
                let cost = if matches!(kind, BLOB | BIT | BIGNUM) {
                    n.checked_mul(2)
                        .and_then(|n| n.checked_add(2))
                        .ok_or("blob overflow")?
                } else {
                    n
                };
                budget.bytes(cost)?;
                let bytes = if n == 0 {
                    &[][..]
                } else {
                    if p.is_null() || n > isize::MAX as usize {
                        return Err("invalid string pointer");
                    }
                    std::slice::from_raw_parts(p.cast::<u8>(), n)
                };
                if matches!(kind, BLOB | BIT | BIGNUM) {
                    const HEX: &[u8] = b"0123456789abcdef";
                    let mut out = String::with_capacity(cost);
                    out.push_str("0x");
                    for b in bytes {
                        out.push(char::from(HEX[(b >> 4) as usize]));
                        out.push(char::from(HEX[(b & 15) as usize]));
                    }
                    json!(out)
                } else {
                    json!(std::str::from_utf8(bytes).map_err(|_| "invalid text encoding")?)
                }
            }
            LIST | MAP | ARRAY => {
                let (child, start, count, child_len) = if kind == ARRAY {
                    let width = ffi::duckdb_array_type_array_size(ty.0);
                    (
                        ffi::duckdb_array_vector_get_child(v),
                        row.checked_mul(width).ok_or("array offset overflow")?,
                        width,
                        len.checked_mul(width).ok_or("array length overflow")?,
                    )
                } else {
                    let entry = scalar::<ffi::duckdb_list_entry>(v, row)?;
                    (
                        ffi::duckdb_list_vector_get_child(v),
                        entry.offset,
                        entry.length,
                        ffi::duckdb_list_vector_get_size(v),
                    )
                };
                let end = start.checked_add(count).ok_or("list length overflow")?;
                if end > child_len || count > budget.values as ffi::idx_t {
                    return Err("list bounds or budget exceeded");
                }
                let mut values = Vec::new();
                for i in start..end {
                    values.push(read_cell(child, i, child_len, budget, depth + 1)?);
                }
                Value::Array(values)
            }
            STRUCT => {
                let mut object = Map::new();
                for i in 0..ffi::duckdb_struct_type_child_count(ty.0) {
                    let name = NativeString(sedna_duckdb_struct_name(ty.0, i)).copy(budget)?;
                    let child = ffi::duckdb_struct_vector_get_child(v, i);
                    let value = read_cell(child, row, len, budget, depth + 1)?;
                    if object.insert(name, value).is_some() {
                        return Err("duplicate struct field");
                    }
                }
                Value::Object(object)
            }
            ENUM => {
                let index = match ffi::duckdb_enum_internal_type(ty.0) {
                    UTINYINT => u64::from(scalar::<u8>(v, row)?),
                    USMALLINT => u64::from(scalar::<u16>(v, row)?),
                    UINTEGER => u64::from(scalar::<u32>(v, row)?),
                    _ => return Err("unknown enum storage"),
                };
                if index >= ffi::duckdb_enum_dictionary_size(ty.0) as u64 {
                    return Err("invalid enum index");
                }
                json!(
                    NativeString(sedna_duckdb_enum_value(ty.0, index as ffi::idx_t))
                        .copy(budget)?
                )
            }
            UNION => {
                // DuckDB 1.5.6 UnionVector::GetTags/GetMember and
                // LogicalType::UNION: a struct with a UTINYINT tag at
                // child zero, followed by one vector per member. The
                // public C struct child accessor uses these same entries.
                // Decode only the selected member, as the legacy binding
                // projects Union(Value) without its discriminant.
                let tags = ffi::duckdb_struct_vector_get_child(v, 0);
                let tag = read_cell(tags, row, len, budget, depth + 1)?;
                if tag.is_null() {
                    return Ok(Value::Null);
                }
                let tag = tag.as_u64().ok_or("invalid union tag")?;
                if tag >= ffi::duckdb_union_type_member_count(ty.0) {
                    return Err("union tag out of bounds");
                }
                let member = ffi::duckdb_struct_vector_get_child(v, tag + 1);
                read_cell(member, row, len, budget, depth + 1)?
            }
            ffi::DUCKDB_TYPE_DUCKDB_TYPE_UUID => {
                // Legacy non-lossless Arrow conversion projects UUID as
                // canonical text. Charge the exact payload before formatting.
                let mut out = [0_u8; 36];
                budget.bytes(out.len())?;
                if sedna_duckdb_format_uuid(v, row, len, out.as_mut_ptr().cast(), 36) != 1 {
                    return Err("invalid native UUID");
                }
                json!(std::str::from_utf8(&out).map_err(|_| "invalid UUID encoding")?)
            }
            // Fail closed for other unqualified special representations.
            _ => return Err("unsupported native logical type"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        rows: 5000,
        values: 20000,
        bytes: 100000,
    };

    fn query(conn: &mut Connection, sql: &str) -> Rows {
        conn.prepare(sql)
            .expect("prepare")
            .query(&[], LIMITS)
            .expect("query")
    }

    #[test]
    fn cpp_exception_boundary_returns_failure() {
        // The probe deliberately throws inside the same catch helper used
        // by native allocation/copy. It never unwinds into Rust.
        assert_eq!(unsafe { sedna_duckdb_boundary_probe() }, 0);
    }

    #[test]
    fn union_tags_select_only_the_active_member() {
        let mut conn = Connection::open(None).expect("open");
        let result = query(
            &mut conn,
            "SELECT CASE WHEN i=0 THEN union_value(n := 42)::UNION(n INTEGER, s VARCHAR) WHEN i=1 THEN union_value(s := 'text')::UNION(n INTEGER, s VARCHAR) ELSE NULL::UNION(n INTEGER, s VARCHAR) END AS u FROM range(3) t(i) ORDER BY i",
        );
        assert_eq!(result.columns[0].logical_type, "json");
        assert_eq!(
            result.rows,
            vec![vec![json!(42)], vec![json!("text")], vec![Value::Null]]
        );
    }

    #[test]
    fn prepare_failure_does_not_publish_handle_and_connection_recovers() {
        let mut conn = Connection::open(None).expect("open");
        // SAFETY: The test borrows the live connection exclusively.
        assert_eq!(
            unsafe { sedna_duckdb_prepare_failure_probe(conn.inner.conn) },
            1
        );
        assert!(conn.prepare("SELECT FROM").is_err());
        let rows = conn
            .prepare("SELECT CAST(? AS BIGINT)")
            .expect("prepare after injected failure")
            .query(&[Param::I64(42)], LIMITS)
            .expect("bound query");
        assert_eq!(rows.rows, vec![vec![json!(42)]]);
    }

    #[test]
    fn bound_values_transaction_and_reopen() {
        let root = tempfile::tempdir().expect("temporary database root");
        let path = root.path().join("scratch.duckdb");
        let mut conn = Connection::open(Some(&path)).expect("open");
        conn.execute_batch("CREATE TABLE t (id UBIGINT, s VARCHAR, b BLOB, d DOUBLE, n BIGINT); BEGIN TRANSACTION;").expect("setup");
        {
            let mut insert = conn
                .prepare("INSERT INTO t VALUES (?, ?, ?, ?, ?)")
                .expect("prepare insert");
            insert
                .execute(&[
                    Param::U64(u64::MAX),
                    Param::Text("a'\\; DROP TABLE t; --\0é"),
                    Param::Blob(&[0, 255, 16]),
                    Param::F64(1.25),
                    Param::Null,
                ])
                .expect("bound insert");
            assert!(insert.execute(&[Param::I64(1)]).is_err());
        }
        conn.execute_batch("COMMIT; BEGIN TRANSACTION; INSERT INTO t VALUES (1, 'rollback', NULL, 0, 0); ROLLBACK;").expect("transaction");
        drop(conn);
        let mut conn = Connection::open(Some(&path)).expect("reopen");
        let rows = query(&mut conn, "SELECT * FROM t");
        assert_eq!(
            rows.rows,
            vec![vec![
                json!(u64::MAX),
                json!("a'\\; DROP TABLE t; --\0é"),
                json!("0x00ff10"),
                json!(1.25),
                Value::Null
            ]]
        );
        drop(conn);
        root.close().expect("database resources released");
    }

    #[test]
    fn nested_temporal_exact_numbers_and_multichunk() {
        let mut conn = Connection::open(None).expect("open");
        let rows = query(&mut conn, "SELECT 170141183460469231731687303715884105727::HUGEINT AS h, 340282366920938463463374607431768211455::UHUGEINT AS u, '-123456789012345678901234567890.1234'::DECIMAL(34,4) AS d, DATE '1970-01-02' AS day, TIMESTAMP '1970-01-01 00:00:00.000001' AS ts, TIME '00:00:00.000001' AS tm, INTERVAL '1 month 2 days 3 microseconds' AS duration, {'a': [1, NULL, 3], 'b': 'hello'} AS nested, [1, NULL]::INTEGER[2] AS arr, MAP {'x': 5, 'y': NULL} AS map");
        assert_eq!(
            rows.rows[0],
            vec![
                json!(i128::MAX.to_string()),
                json!(u128::MAX.to_string()),
                json!("-123456789012345678901234567890.1234"),
                json!(1),
                json!(1),
                json!(1),
                json!({"months":1,"days":2,"nanos":3000}),
                json!({"a":[1,null,3],"b":"hello"}),
                json!([1, null]),
                json!([{"key":"x","value":5},{"key":"y","value":null}]),
            ]
        );
        let rows = query(&mut conn, "SELECT i FROM range(4097) t(i) ORDER BY i");
        assert_eq!(rows.rows.len(), 4097);
        assert_eq!(rows.rows[4096], vec![json!(4096)]);
        assert_eq!(
            query(&mut conn, "SELECT 1 AS x WHERE false").columns[0].name,
            "x"
        );
    }

    #[test]
    fn constant_and_selected_nested_vectors() {
        let mut conn = Connection::open(None).expect("open");
        let rows = query(
            &mut conn,
            "SELECT 42 AS c, {'a': [1, NULL, 3]} AS nested, i % 3 AS k \
             FROM range(4100) t(i) WHERE i % 2 = 1 ORDER BY i",
        );
        assert_eq!(rows.rows.len(), 2050);
        for (index, row) in rows.rows.iter().enumerate() {
            assert_eq!(
                row,
                &vec![
                    json!(42),
                    json!({"a":[1,null,3]}),
                    json!((2 * index + 1) % 3),
                ]
            );
        }
    }

    #[test]
    fn uuid_projection_and_budget() {
        let mut conn = Connection::open(None).expect("open");
        let sql = "SELECT '01234567-89ab-cdef-0123-456789abcdef'::UUID AS u";
        let rows = query(&mut conn, sql);
        assert_eq!(rows.columns[0].logical_type, "string");
        assert_eq!(
            rows.rows,
            vec![vec![json!("01234567-89ab-cdef-0123-456789abcdef")]]
        );
        let nested = query(
            &mut conn,
            "SELECT ['00000000-0000-0000-0000-000000000000'::UUID, NULL, 'ffffffff-ffff-ffff-ffff-ffffffffffff'::UUID] AS u",
        );
        assert_eq!(
            nested.rows,
            vec![vec![json!([
                "00000000-0000-0000-0000-000000000000",
                null,
                "ffffffff-ffff-ffff-ffff-ffffffffffff"
            ])]]
        );
        // One metadata byte and 36 payload bytes.
        assert!(conn
            .prepare(sql)
            .expect("prepare")
            .query(
                &[],
                Limits {
                    bytes: 36,
                    ..LIMITS
                }
            )
            .is_err());
        assert!(conn
            .prepare(sql)
            .expect("prepare")
            .query(
                &[],
                Limits {
                    bytes: 37,
                    ..LIMITS
                }
            )
            .is_ok());
        assert_eq!(query(&mut conn, "SELECT 42").rows, vec![vec![json!(42)]]);
    }

    #[test]
    fn time_tz_and_bit_projection() {
        let mut conn = Connection::open(None).expect("open");
        let times = query(
            &mut conn,
            "SELECT '12:34:56.123456+02:30'::TIMETZ AS a, '12:34:56.123456-05:00'::TIMETZ AS b, NULL::TIMETZ AS n",
        );
        assert_eq!(times.columns[0].logical_type, "time");
        assert_eq!(times.columns[1].logical_type, "time");
        assert_eq!(
            times.rows,
            vec![vec![
                json!(45_296_123_456_i64),
                json!(45_296_123_456_i64),
                Value::Null
            ]]
        );
        let sql = "SELECT '10101'::BIT AS b";
        let bits = query(&mut conn, sql);
        assert_eq!(bits.columns[0].logical_type, "blob");
        let value = bits.rows[0][0].clone();
        let encoded = value.as_str().expect("hex projection");
        assert!(encoded.starts_with("0x"));
        let nested = query(&mut conn, "SELECT ['10101'::BIT, NULL] AS b");
        assert_eq!(nested.rows, vec![vec![json!([value.clone(), null])]]);
        // One metadata byte plus the complete hex payload.
        assert!(conn
            .prepare(sql)
            .expect("prepare")
            .query(
                &[],
                Limits {
                    bytes: encoded.len(),
                    ..LIMITS
                }
            )
            .is_err());
        assert!(conn
            .prepare(sql)
            .expect("prepare")
            .query(
                &[],
                Limits {
                    bytes: encoded.len() + 1,
                    ..LIMITS
                }
            )
            .is_ok());
        assert_eq!(query(&mut conn, "SELECT 42").rows, vec![vec![json!(42)]]);
    }

    #[test]
    fn bignum_projection_and_budget() {
        let mut conn = Connection::open(None).expect("open");
        let sql = "SELECT '12345678901234567890123456789012345678901234567890'::BIGNUM AS b";
        let result = query(&mut conn, sql);
        assert_eq!(result.columns[0].logical_type, "blob");
        let value = result.rows[0][0].clone();
        let encoded = value.as_str().expect("hex projection");
        assert!(encoded.starts_with("0x"));
        let nested = query(
            &mut conn,
            "SELECT ['12345678901234567890123456789012345678901234567890'::BIGNUM, NULL] AS b",
        );
        assert_eq!(nested.rows, vec![vec![json!([value.clone(), null])]]);
        assert!(conn
            .prepare(sql)
            .expect("prepare")
            .query(
                &[],
                Limits {
                    bytes: encoded.len(),
                    ..LIMITS
                }
            )
            .is_err());
        assert!(conn
            .prepare(sql)
            .expect("prepare")
            .query(
                &[],
                Limits {
                    bytes: encoded.len() + 1,
                    ..LIMITS
                }
            )
            .is_ok());
        assert_eq!(query(&mut conn, "SELECT 42").rows, vec![vec![json!(42)]]);
    }

    #[test]
    fn bounds_and_recovery() {
        let mut conn = Connection::open(None).expect("open");
        assert!(conn
            .prepare("SELECT i FROM range(2) t(i)")
            .expect("prepare")
            .query(&[], Limits { rows: 1, ..LIMITS })
            .is_err());
        assert!(conn
            .prepare("SELECT repeat('a', 100)")
            .expect("prepare")
            .query(
                &[],
                Limits {
                    bytes: 10,
                    ..LIMITS
                }
            )
            .is_err());
        assert!(conn
            .prepare("SELECT [1,2,3,4]")
            .expect("prepare")
            .query(
                &[],
                Limits {
                    values: 3,
                    ..LIMITS
                }
            )
            .is_err());
        assert_eq!(query(&mut conn, "SELECT 42").rows, vec![vec![json!(42)]]);
    }

    #[test]
    fn borrowed_nested_projection_enforces_budget_and_recovers() {
        let mut conn = Connection::open(None).expect("open");
        let sql = "SELECT [repeat('x', 128), repeat('y', 128)] FROM range(64)";
        assert!(conn
            .prepare(sql)
            .expect("prepare")
            .query(
                &[],
                Limits {
                    bytes: 100,
                    ..LIMITS
                }
            )
            .is_err());
        assert!(conn
            .prepare("SELECT [1, 2, 3, 4] FROM range(64)")
            .expect("prepare")
            .query(
                &[],
                Limits {
                    values: 150,
                    ..LIMITS
                }
            )
            .is_err());
        let rows = query(&mut conn, "SELECT [1, NULL, 3], NULL::INTEGER[]");
        assert_eq!(rows.rows, vec![vec![json!([1, null, 3]), Value::Null]]);
    }

    #[test]
    fn rectangular_budget_and_null_boolean_projection() {
        let mut conn = Connection::open(None).expect("open");
        let sql = "SELECT i, i % 2 = 0 AS even, NULL::BOOLEAN AS missing \
                   FROM range(10) t(i)";
        // Three metadata entries plus ten rows with three cells each.
        assert!(conn
            .prepare(sql)
            .expect("prepare")
            .query(
                &[],
                Limits {
                    values: 42,
                    ..LIMITS
                }
            )
            .is_err());
        let rows = conn
            .prepare(sql)
            .expect("prepare after rejected result")
            .query(
                &[],
                Limits {
                    values: 43,
                    ..LIMITS
                },
            )
            .expect("exact rectangular budget");
        for (i, row) in rows.rows.iter().enumerate() {
            assert_eq!(row, &vec![json!(i), json!(i % 2 == 0), Value::Null]);
        }
    }

    #[test]
    fn session_bootstrap_metadata_and_repeated_ingest() {
        let root = tempfile::tempdir().expect("temporary database root");
        let path = root.path().join("session.duckdb");
        assert!(Connection::open_session(&path, 0).is_err());
        assert!(!path.exists());
        let mut conn = Connection::open_session(&path, 64).expect("bounded session");
        let setting = query(&mut conn, "SELECT current_setting('memory_limit')");
        assert!(setting.rows[0][0].as_str().is_some());
        conn.execute_batch("CREATE TABLE t (i BIGINT NOT NULL, s VARCHAR); BEGIN TRANSACTION;")
            .expect("setup");
        {
            let mut insert = conn.prepare("INSERT INTO t VALUES (?, ?)").expect("insert");
            insert
                .execute(&[Param::I64(1), Param::Text("first")])
                .expect("first row");
            insert
                .execute(&[Param::I64(2), Param::Null])
                .expect("second row");
            assert!(insert.execute(&[Param::I64(3)]).is_err());
        }
        conn.execute_batch("COMMIT;").expect("commit");
        let metadata = conn
            .prepare(
                "SELECT column_name, data_type, is_nullable \
                 FROM information_schema.columns \
                 WHERE table_schema = ?1 AND table_name = ?2 \
                 ORDER BY ordinal_position LIMIT 32",
            )
            .expect("metadata")
            .query(&[Param::Text("main"), Param::Text("t")], LIMITS)
            .expect("metadata rows");
        assert_eq!(
            metadata.rows,
            vec![
                vec![json!("i"), json!("BIGINT"), json!("NO")],
                vec![json!("s"), json!("VARCHAR"), json!("YES")],
            ]
        );
        let info = query(&mut conn, "PRAGMA table_info('t')");
        assert_eq!(info.rows.len(), 2);
        assert_eq!(info.rows[0][1], json!("i"));
        assert_eq!(info.rows[1][2], json!("VARCHAR"));
        assert_eq!(
            query(&mut conn, "SELECT COUNT(*) FROM t").rows,
            vec![vec![json!(2)]]
        );
        let page = query(
            &mut conn,
            "SELECT * FROM (SELECT i, s FROM t ORDER BY i) AS scratchpad_query LIMIT 1 OFFSET 1",
        );
        assert_eq!(page.rows, vec![vec![json!(2), Value::Null]]);
        drop(conn);
        let mut conn = Connection::open_session(&path, 64).expect("reopen bounded session");
        assert_eq!(
            query(&mut conn, "SELECT current_setting('memory_limit')"),
            setting
        );
        conn.execute_batch("DROP TABLE t;").expect("drop table");
        drop(conn);
        root.close().expect("database resources released");
    }

    #[test]
    fn interrupt_keeps_connection_reusable() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};
        let mut conn = Connection::open(None).expect("open");
        let handle = conn.interrupt_handle();
        let finished = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let start = Instant::now();
                while !finished.load(Ordering::Acquire) && start.elapsed() < Duration::from_secs(10)
                {
                    std::thread::sleep(Duration::from_millis(10));
                    handle.interrupt();
                }
            });
            let result = conn
                .prepare("SELECT sum(sin(i::DOUBLE)) FROM range(1000000000) t(i)")
                .and_then(|mut statement| statement.query(&[], LIMITS));
            finished.store(true, Ordering::Release);
            assert!(result.is_err());
        });
        drop(handle);
        assert_eq!(query(&mut conn, "SELECT 42").rows, vec![vec![json!(42)]]);
    }
}
