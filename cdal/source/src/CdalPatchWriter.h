#pragma once

// Include the translation unit's existing QuiescedPatch.h before this header.
#include <cdal/hooks.h>
#include "SafIdentity.h"
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <mutex>
#include <new>
#include <vector>

namespace saf_cdal {

bool VerifiedPatchSpan(uintptr_t address, size_t length);

namespace patch_writer_detail {

using quiesced_patch::Check;
using quiesced_patch::Report;
using quiesced_patch::SameBytes;
using quiesced_patch::Stage;

inline constexpr size_t maxPatches = 32;
inline constexpr size_t maxCheckSize = 0x4000;
inline constexpr cdal_hook_options options{sizeof(cdal_hook_options), saf_identity::MenuName, 0};
using Bytes = std::array<uint8_t, sizeof(quiesced_patch::Patch::before)>;

struct Span {
    uintptr_t address = 0;
    size_t size = 0;

    bool Valid() const { return address && size && size <= (std::numeric_limits<uintptr_t>::max)() - address; }
    const uint8_t* Data() const { return reinterpret_cast<const uint8_t*>(address); }
    uintptr_t End() const { return address + size; }

    bool Overlaps(const Span& other) const { return address < other.End() && other.address < End(); }
    bool operator==(const Span& other) const { return address == other.address && size == other.size; }
};

struct Registration {
    Span span;
    Bytes original{};
    Bytes replacement{};
    cdal_hook_handle handle = 0;

    const Bytes& Live() const { return handle ? replacement : original; }
};

struct Operation {
    Registration before;
    Registration current;
    Bytes after{};
    size_t record = 0;
    bool attempted = false;
    bool registered = false;
};

struct Registry {
    std::mutex mutex;
    // Keep the verified original even when the span has no active registration.
    std::vector<Registration> sites;
};

struct Failure {
    Stage stage = Stage::None;
    DWORD error = 0;
    cdal_result cdal = CDAL_OK;
    explicit operator bool() const { return stage != Stage::None; }
};

inline bool IsRegistered(const Registration& site) {
    const uint32_t count = cdal_hook_count();
    for (uint32_t i = 0; i < count; ++i) {
        cdal_hook_info info{};
        info.struct_size = sizeof(info);
        if (cdal_hook_at(i, &info) == CDAL_OK && info.handle == site.handle) {
            return info.kind == CDAL_HOOK_PATCH && info.target == site.span.address &&
                info.priority == options.priority && info.owner && std::strcmp(info.owner, options.owner) == 0;
        }
    }
    return false;
}

inline Failure CheckRegistration(const Registration& site) {
    if (site.handle && !IsRegistered(site)) return {Stage::ExpectedBytes, ERROR_NOT_OWNER};
    Bytes original{};
    uint32_t changed = 0;
    const auto result = cdal_read_original(site.span.address, original.data(), site.span.size, &changed);
    if (result != CDAL_OK) return {Stage::ExpectedBytes, ERROR_READ_FAULT, result};
    if ((changed != 0) != (site.handle != 0)) return {Stage::ExpectedBytes, ERROR_SHARING_VIOLATION};
    if (std::memcmp(original.data(), site.original.data(), site.span.size) != 0 ||
        !SameBytes(site.span.Data(), site.Live().data(), site.span.size)) {
        return {Stage::ExpectedBytes, ERROR_INVALID_DATA};
    }
    return {};
}

inline Failure Transition(Operation& op, const Bytes& desired, bool rollback = false) {
    auto& site = op.current;
    const auto span = site.span;
    if (std::memcmp(site.Live().data(), desired.data(), span.size) == 0) return CheckRegistration(site);

    if (!VerifiedPatchSpan(span.address, span.size)) return {Stage::Resolver, ERROR_INVALID_ADDRESS};
    if (site.handle) {
        // On rollback, CDAL may have captured a different original in the registration
        // race. Unregister only our exact live replacement and let CDAL restore its copy.
        if (!rollback) {
            if (const auto failure = CheckRegistration(site)) return failure;
        } else if (!IsRegistered(site) || !SameBytes(span.Data(), site.replacement.data(), span.size)) {
            return {Stage::Restore, ERROR_NOT_OWNER};
        }
        op.attempted = true;
        const auto result = cdal_unhook(site.handle);
        if (result != CDAL_OK) return {Stage::Restore, ERROR_WRITE_FAULT, result};
        site.handle = 0;

        if (std::memcmp(site.original.data(), desired.data(), span.size) == 0) return CheckRegistration(site);
        if (!VerifiedPatchSpan(span.address, span.size)) return {Stage::Resolver, ERROR_INVALID_ADDRESS};
    }

    if (const auto failure = CheckRegistration(site)) return failure;
    op.attempted = true;
    cdal_hook_handle handle = 0;
    const auto result = cdal_patch(span.address, desired.data(), span.size, &options, &handle);
    if (handle) {
        site.handle = handle;
        site.replacement = desired;
        op.registered = true;
    }
    if (result != CDAL_OK || !handle) {
        const DWORD error = result == CDAL_E_CONFLICT ? ERROR_SHARING_VIOLATION : ERROR_WRITE_FAULT;
        return {Stage::Protect, error, result};
    }
    return CheckRegistration(site);
}

inline bool CheckWitnesses(const Check* checks, size_t count, const Operation* operations,
                          size_t completed, Report& report) {
    std::array<uint8_t, maxCheckSize> expected;
    for (size_t i = 0; i < count; ++i) {
        const auto& check = checks[i];
        const Span witness{reinterpret_cast<uintptr_t>(check.address), check.size};
        std::memcpy(expected.data(), check.expected, check.size);
        for (size_t j = 0; j < completed; ++j) {
            const auto& op = operations[j];
            const auto span = op.current.span;
            if (!op.attempted || !witness.Overlaps(span)) continue;
            const auto begin = witness.address > span.address ? witness.address : span.address;
            const auto end = witness.End() < span.End() ? witness.End() : span.End();
            std::memcpy(expected.data() + (begin - witness.address),
                op.current.Live().data() + (begin - span.address), end - begin);
        }
        if (!SameBytes(check.address, expected.data(), check.size)) {
            report.Fail(Stage::ContractBytes, ERROR_INVALID_DATA, 0, static_cast<unsigned>(i));
            return false;
        }
    }
    return true;
}

} // namespace patch_writer_detail

inline bool WriteCodeTransaction(const quiesced_patch::Patch* patches, size_t count,
                                 quiesced_patch::Report* out = nullptr,
                                 const quiesced_patch::Check* checks = nullptr, size_t checkCount = 0) {
    using namespace patch_writer_detail;
    Report local{};
    auto& report = out ? *out : local;
    report = {};
    report.allResumed = true; // CDAL owns thread and page protection handling.

    if (!patches || !count || count > maxPatches || checkCount > 512 || (checkCount && !checks)) {
        report.Fail(Stage::Arguments, ERROR_INVALID_PARAMETER);
        return false;
    }
    size_t checkedBytes = 0;
    for (size_t i = 0; i < checkCount; ++i) {
        const auto& check = checks[i];
        const Span span{reinterpret_cast<uintptr_t>(check.address), check.size};
        if (!span.Valid() || !check.expected || check.size > maxCheckSize || check.size > 0x10000 - checkedBytes) {
            report.Fail(Stage::Arguments, ERROR_INVALID_PARAMETER, 0, static_cast<unsigned>(i));
            return false;
        }
        checkedBytes += check.size;
    }

    static Registry registry;
    const std::lock_guard lock(registry.mutex);
    const auto priorCount = registry.sites.size();
    std::array<Operation, maxPatches> operations{};
    for (size_t i = 0; i < count; ++i) {
        const auto& patch = patches[i];
        auto& op = operations[i];
        const Span span{reinterpret_cast<uintptr_t>(patch.address), patch.size};
        if (!span.Valid() || span.size > op.after.size()) {
            report.Fail(Stage::Arguments, ERROR_INVALID_PARAMETER, 0, static_cast<unsigned>(i));
            return false;
        }
        for (size_t j = 0; j < i; ++j) {
            if (span.Overlaps(operations[j].current.span)) {
                report.Fail(Stage::Arguments, ERROR_INVALID_PARAMETER, 0, static_cast<unsigned>(i));
                return false;
            }
        }
        if (!VerifiedPatchSpan(span.address, span.size)) {
            report.Fail(Stage::Resolver, ERROR_INVALID_ADDRESS, 0, static_cast<unsigned>(i));
            return false;
        }

        op.before.span = span;
        std::memcpy(op.before.original.data(), patch.before, span.size);
        op.record = priorCount;
        for (size_t j = 0; j < priorCount; ++j) {
            const auto& site = registry.sites[j];
            if (span == site.span) {
                op.before = site;
                op.record = j;
            } else if (site.handle && span.Overlaps(site.span)) {
                report.Fail(Stage::ExpectedBytes, ERROR_SHARING_VIOLATION, 0, static_cast<unsigned>(i));
                return false;
            }
        }
        op.current = op.before;
        std::memcpy(op.after.data(), patch.after, span.size);
    }

    const auto setFailure = [&](Failure failure, size_t index) {
        report.Fail(failure.stage, failure.error, static_cast<LONG>(failure.cdal), static_cast<unsigned>(index));
    };
    const auto checkBeforeBytes = [&] {
        for (size_t i = 0; i < count; ++i) {
            if (!SameBytes(patches[i].address, patches[i].before, patches[i].size)) report.unchanged = false;
        }
    };

    report.attempts = 1;
    for (size_t i = 0; i < count; ++i) {
        const auto& site = operations[i].before;
        if (std::memcmp(patches[i].before, site.Live().data(), site.span.size) != 0) {
            setFailure({Stage::ExpectedBytes, ERROR_INVALID_DATA}, i);
            checkBeforeBytes();
            return false;
        }
        if (const auto failure = CheckRegistration(site)) {
            setFailure(failure, i);
            checkBeforeBytes();
            return false;
        }
    }
    if (!CheckWitnesses(checks, checkCount, operations.data(), 0, report)) {
        checkBeforeBytes();
        return false;
    }
    try {
        registry.sites.reserve(priorCount + count);
    } catch (const std::bad_alloc&) {
        report.Fail(Stage::BufferLimit, ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }

    for (size_t i = 0; i < count; ++i) {
        if (i && !CheckWitnesses(checks, checkCount, operations.data(), i, report)) break;
        if (const auto failure = Transition(operations[i], operations[i].after)) {
            setFailure(failure, i);
            break;
        }
    }
    if (report.stage == Stage::None) {
        for (size_t i = 0; i < count; ++i) {
            if (const auto failure = CheckRegistration(operations[i].current)) {
                setFailure(failure, i);
                break;
            }
        }
    }
    if (report.stage == Stage::None) CheckWitnesses(checks, checkCount, operations.data(), count, report);

    report.success = report.stage == Stage::None;
    if (!report.success) {
        for (size_t i = count; i != 0; --i) {
            auto& op = operations[i - 1];
            if (!op.attempted) continue;
            if (const auto failure = Transition(op, op.before.Live(), true)) {
                if (report.rollbackOk) report.rollbackError = failure.error;
                report.rollbackOk = false;
            }
        }
    }
    for (size_t i = 0; i < count; ++i) {
        const auto& op = operations[i];
        if (op.record < priorCount) registry.sites[op.record] = op.current;
        else if (op.registered) registry.sites.push_back(op.current);
    }
    checkBeforeBytes();
    return report.success;
}

} // namespace saf_cdal
