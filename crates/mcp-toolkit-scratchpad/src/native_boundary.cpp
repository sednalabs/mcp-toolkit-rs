// A C++ exception must never unwind through the Rust C ABI. These DuckDB
// 1.5.6 entry points can throw (e.g. copy allocations and enum GetValue).
// Compile against the exact bundled header, not a redeclared ABI.
#include "duckdb.h"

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

extern "C" duckdb_selection_vector sedna_duckdb_create_selection(idx_t size) noexcept {
    return catch_or([&] { return duckdb_create_selection_vector(size); },
                    static_cast<duckdb_selection_vector>(nullptr));
}

extern "C" duckdb_logical_type sedna_duckdb_column_type(duckdb_vector vector) noexcept {
    return catch_or([&] { return duckdb_vector_get_column_type(vector); },
                    static_cast<duckdb_logical_type>(nullptr));
}

extern "C" int sedna_duckdb_copy_vector(duckdb_vector src, duckdb_vector dst,
                                       duckdb_selection_vector sel, idx_t count) noexcept {
    return catch_or([&] {
        duckdb_vector_copy_sel(src, dst, sel, count, 0, 0);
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

// Used only by the Rust unit test. No MCP path exposes this probe.
extern "C" int sedna_duckdb_boundary_probe() noexcept {
    return catch_or([]() -> int { throw 1; }, 0);
}
