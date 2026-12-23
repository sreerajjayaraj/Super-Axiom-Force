// Build with MSVC x64 /std:c++latest /EHsc /DNOMINMAX, CDAL's include path and cdal.lib.
#include "SuperAxiomForce/QuiescedPatch.h"
#include "CdalPatchWriter.h"

#include <cstdio>
#include <cstdlib>

namespace {

using quiesced_patch::Check;
using quiesced_patch::Patch;
using quiesced_patch::Report;
using quiesced_patch::Stage;
using saf_cdal::WriteCodeTransaction;

constexpr uint8_t stock[]{0, 0};
constexpr uint8_t enabled[]{0x90, 0x91};
constexpr uint8_t updated[]{0x92, 0x93};
constexpr uint8_t foreign[]{0xCC, 0xCC};
constexpr cdal_hook_options foreignOptions{sizeof(cdal_hook_options), "Offline foreign owner", 0};

enum class Refusal { None, AfterApply, AfterRemove, AfterRemoveWithForeignPatch };

uint8_t* code;
Refusal refusal = Refusal::None;
cdal_hook_handle foreignHandle = 0;

void Require(bool condition, const char* message) {
    if (!condition) {
        std::fprintf(stderr, "FAIL: %s\n", message);
        std::exit(1);
    }
}

bool HasBytes(size_t offset, const uint8_t (&bytes)[2]) {
    return quiesced_patch::SameBytes(code + offset, bytes, sizeof(bytes));
}

void ForeignPatch(size_t offset, const uint8_t (&bytes)[2]) {
    Require(cdal_patch(reinterpret_cast<uintptr_t>(code + offset), bytes, sizeof(bytes),
        &foreignOptions, &foreignHandle) == CDAL_OK && foreignHandle, "fixture foreign registration");
}

void RemoveForeignPatch() {
    Require(cdal_unhook(foreignHandle) == CDAL_OK, "fixture foreign removal");
    foreignHandle = 0;
}

Patch Change(size_t offset, const uint8_t (&before)[2], const uint8_t (&after)[2]) {
    return {code + offset, 2, {before[0], before[1]}, {after[0], after[1]}};
}

void Preflight() {
    Report report;
    Patch group[]{Change(0, stock, enabled), Change(4, updated, enabled)};
    Require(!WriteCodeTransaction(group, 2, &report) && report.stage == Stage::ExpectedBytes &&
        report.patch == 1 && HasBytes(0, stock) && cdal_hook_count() == 0, "later byte mismatch blocks the group");

    group[1] = Change(8, stock, enabled);
    Require(!WriteCodeTransaction(group, 2, &report) && report.patch == 1 &&
        HasBytes(0, stock) && cdal_hook_count() == 0, "unapproved span blocks the group");
    group[1] = Change(4, stock, enabled);
    group[1].size = 1;
    Require(!WriteCodeTransaction(group, 2, &report) && report.patch == 1 &&
        HasBytes(0, stock) && cdal_hook_count() == 0, "approval requires the exact span width");
    group[1] = group[0];
    Require(!WriteCodeTransaction(group, 2, &report) && report.stage == Stage::Arguments &&
        cdal_hook_count() == 0, "duplicate spans are refused");

    const uint8_t wrongWitness[]{0, 1};
    const Check witness{code + 2, wrongWitness, sizeof(wrongWitness)};
    Require(!WriteCodeTransaction(group, 1, &report, &witness, 1) &&
        report.stage == Stage::ContractBytes && HasBytes(0, stock), "changed witness blocks a write");
}

void ApplyReplaceAndRestore() {
    Report report;
    const Patch group[]{Change(0, stock, enabled), Change(4, stock, enabled)};
    const uint8_t fullWitness[6]{};
    const Check witness{code, fullWitness, sizeof(fullWitness)};
    Require(WriteCodeTransaction(group, 2, &report, &witness, 1) && report.success &&
        !report.unchanged && HasBytes(0, enabled) && HasBytes(4, enabled), "group applies with an overlapping witness");

    cdal_hook_info info{};
    info.struct_size = sizeof(info);
    Require(cdal_hook_at(0, &info) == CDAL_OK && info.kind == CDAL_HOOK_PATCH &&
        info.priority == 0 && std::strcmp(info.owner, saf_identity::MenuName) == 0,
        "registrations use SAF ownership and priority");

    const auto update = Change(0, enabled, updated);
    Require(WriteCodeTransaction(&update, 1) && HasBytes(0, updated) && cdal_hook_count() == 2,
        "owned bytes can be replaced without stacking registrations");
    const Patch restore[]{Change(0, updated, stock), Change(4, enabled, stock)};
    Require(WriteCodeTransaction(restore, 2) && HasBytes(0, stock) && HasBytes(4, stock) &&
        cdal_hook_count() == 0, "disable restores stock by removing both registrations");
}

void RejectForeignBytes() {
    ForeignPatch(4, enabled);
    const Patch group[]{Change(0, stock, enabled), Change(4, enabled, stock)};
    Report report;
    Require(!WriteCodeTransaction(group, 2, &report) && report.patch == 1 && HasBytes(0, stock) &&
        HasBytes(4, enabled) && cdal_hook_count() == 1, "matching bytes from another owner confer no ownership");
    RemoveForeignPatch();
}

void RollBackAppliedRegistration() {
    const Patch group[]{Change(0, stock, enabled), Change(4, stock, enabled)};
    Report report;
    refusal = Refusal::AfterApply;
    const bool success = WriteCodeTransaction(group, 2, &report);
    refusal = Refusal::None;
    Require(!success && report.patch == 1 && report.unchanged && report.rollbackOk &&
        HasBytes(0, stock) && HasBytes(4, stock) && cdal_hook_count() == 0,
        "late refusal removes the earlier registration");
}

void RestorePriorRegistrationOnRollback() {
    const auto apply = Change(0, stock, enabled);
    Require(WriteCodeTransaction(&apply, 1), "fixture installs before successful rollback");
    const Patch group[]{Change(0, enabled, stock), Change(4, stock, enabled)};
    Report report;
    refusal = Refusal::AfterRemove;
    const bool success = WriteCodeTransaction(group, 2, &report);
    refusal = Refusal::None;
    Require(!success && report.patch == 1 && report.unchanged && report.rollbackOk &&
        HasBytes(0, enabled) && HasBytes(4, stock) && cdal_hook_count() == 1,
        "late refusal reinstates the removed registration");
    Require(WriteCodeTransaction(group, 1) && HasBytes(0, stock), "the restored handle remains usable");
}

void PreserveForeignBytesOnIncompleteRollback() {
    const auto apply = Change(0, stock, enabled);
    Require(WriteCodeTransaction(&apply, 1), "fixture installs before disable");
    const Patch group[]{Change(0, enabled, stock), Change(4, stock, enabled)};
    Report report;
    refusal = Refusal::AfterRemoveWithForeignPatch;
    const bool success = WriteCodeTransaction(group, 2, &report);
    refusal = Refusal::None;
    Require(!success && report.patch == 1, "late refusal occurred during mixed group");
    Require(!report.rollbackOk && !report.unchanged && report.rollbackError != 0 &&
        HasBytes(0, foreign) && HasBytes(4, stock), "blocked rollback preserves the foreign bytes and reports failure");
    RemoveForeignPatch();
    Require(WriteCodeTransaction(&apply, 1), "SAF can reapply from stock after the foreign owner leaves");
    Require(WriteCodeTransaction(group, 1) && HasBytes(0, stock), "fixture removes the reapplied registration");
}

} // namespace

bool saf_cdal::VerifiedPatchSpan(uintptr_t address, size_t length) {
    if (length != 2) return false;
    if (address == reinterpret_cast<uintptr_t>(code)) return true;
    if (address != reinterpret_cast<uintptr_t>(code + 4)) return false;
    if (refusal == Refusal::AfterApply && HasBytes(0, enabled)) return false;
    if ((refusal == Refusal::AfterRemove || refusal == Refusal::AfterRemoveWithForeignPatch) &&
        HasBytes(0, stock)) {
        if (refusal == Refusal::AfterRemoveWithForeignPatch) ForeignPatch(0, foreign);
        return false;
    }
    return true;
}

int main() {
    // The private page begins zero-filled. Only CDAL changes its bytes, which are never executed.
    code = static_cast<uint8_t*>(VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READ));
    Require(code != nullptr, "allocate private executable page");
    Preflight();
    ApplyReplaceAndRestore();
    RejectForeignBytes();
    RollBackAppliedRegistration();
    RestorePriorRegistrationOnRollback();
    PreserveForeignBytesOnIncompleteRollback();
    Require(cdal_hook_count() == 0, "all fixture registrations removed");
    Require(VirtualFree(code, 0, MEM_RELEASE) != FALSE, "release private executable page");
    std::puts("CDAL patch writer: 6 offline cases passed");
}
