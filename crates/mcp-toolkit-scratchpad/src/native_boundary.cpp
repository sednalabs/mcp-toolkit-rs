// A C++ exception must never unwind through the Rust C ABI. These DuckDB
// 1.5.6 entry points can throw (e.g. copy allocations and enum GetValue).
// Compile against the exact bundled header, not a redeclared ABI.
#include "duckdb.h"
// libduckdb-sys 1.10506.1 publishes the exact bundled engine include
// directory. The internal header is used only to inspect vector type;
// no hand-written layout or numeric enum assumptions cross the ABI.
#include "duckdb/common/types/vector.hpp"

namespace {
template <class F, class T>
T catch_or(F f, T failure) noexcept {
    try {
        return f();
    } catch (...) {
        return failure;
    }
}
} // namespace

extern "C" duckdb_logical_type sedna_duckdb_column_type(duckdb_vector vector) noexcept {
    return catch_or([&] { return duckdb_vector_get_column_type(vector); },
                    static_cast<duckdb_logical_type>(nullptr));
}

// Exact DuckDB 1.5.6: stream-c.cpp calls QueryResult::Fetch(), which
// calls DataChunk::Flatten(), which calls Vector::Flatten(). Still check
// every vector before a Rust decoder uses raw storage: future changes or
// a non-flat nested child must fail closed, not cause an out-of-bounds read.
extern "C" int sedna_duckdb_is_flat(duckdb_vector vector) noexcept {
    if (!vector) {
        return 0;
    }
    return catch_or([&] {
        auto v = reinterpret_cast<duckdb::Vector *>(vector);
        return v->GetVectorType() == duckdb::VectorType::FLAT_VECTOR ? 1 : 0;
    }, 0);
}

// Distinguish a throwing native fetch from normal end-of-result. DuckDB's
// own catch is std::exception-only and setting error metadata may allocate.
extern "C" int sedna_duckdb_fetch_chunk(duckdb_result result, duckdb_data_chunk *chunk) noexcept {
    if (!chunk) {
        return 0;
    }
    *chunk = nullptr;
    return catch_or([&] {
        *chunk = duckdb_fetch_chunk(result);
        return 1;
    }, 0);
}

extern "C" char *sedna_duckdb_struct_name(duckdb_logical_type type, idx_t index) noexcept {
    return catch_or([&] { return duckdb_struct_type_child_name(type, index); },
                    static_cast<char *>(nullptr));
}

extern "C" char *sedna_duckdb_enum_value(duckdb_logical_type type, idx_t index) noexcept {
    return catch_or([&] { return duckdb_enum_dictionary_value(type, index); },
                    static_cast<char *>(nullptr));
}

// Prepared binding allocates parameter-map entries; execution also allocates
// result metadata after the internal execution catch. Contain both at the ABI.
extern "C" duckdb_state sedna_duckdb_bind_null(duckdb_prepared_statement stmt, idx_t index) noexcept {
    return catch_or([&] { return duckdb_bind_null(stmt, index); }, DuckDBError);
}

extern "C" duckdb_state sedna_duckdb_bind_boolean(duckdb_prepared_statement stmt, idx_t index, bool value) noexcept {
    return catch_or([&] { return duckdb_bind_boolean(stmt, index, value); }, DuckDBError);
}

extern "C" duckdb_state sedna_duckdb_bind_int64(duckdb_prepared_statement stmt, idx_t index, int64_t value) noexcept {
    return catch_or([&] { return duckdb_bind_int64(stmt, index, value); }, DuckDBError);
}

extern "C" duckdb_state sedna_duckdb_bind_uint64(duckdb_prepared_statement stmt, idx_t index, uint64_t value) noexcept {
    return catch_or([&] { return duckdb_bind_uint64(stmt, index, value); }, DuckDBError);
}

extern "C" duckdb_state sedna_duckdb_bind_double(duckdb_prepared_statement stmt, idx_t index, double value) noexcept {
    return catch_or([&] { return duckdb_bind_double(stmt, index, value); }, DuckDBError);
}

extern "C" duckdb_state sedna_duckdb_bind_varchar_length(duckdb_prepared_statement stmt, idx_t index, const char * value, idx_t len) noexcept {
    return catch_or([&] { return duckdb_bind_varchar_length(stmt, index, value, len); }, DuckDBError);
}

extern "C" duckdb_state sedna_duckdb_bind_blob(duckdb_prepared_statement stmt, idx_t index, const void * value, idx_t len) noexcept {
    return catch_or([&] { return duckdb_bind_blob(stmt, index, value, len); }, DuckDBError);
}

extern "C" duckdb_state sedna_duckdb_execute_prepared(duckdb_prepared_statement stmt, duckdb_result *result) noexcept {
    return catch_or([&] { return duckdb_execute_prepared(stmt, result); }, DuckDBError);
}

// Used only by the Rust unit test. No MCP path exposes this probe.
extern "C" int sedna_duckdb_boundary_probe() noexcept {
    return catch_or([]() -> int { throw 1; }, 0);
}
