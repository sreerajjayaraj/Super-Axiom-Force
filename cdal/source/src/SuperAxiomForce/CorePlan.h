#pragma once

#include "ClockAcceleration.h"
#include "CoreOwnerProof.h"
#include "StraightPullAngular.h"

namespace saf_core {

using saf_adaptive::Plan;
using saf_adaptive::Owners;
using saf_adaptive::ObservedBytes;
using saf_adaptive::ObservedTarget;
using saf_adaptive::DecodeRelative;

inline constexpr unsigned kRangeBit = 1, kPullBit = 2, kStraightBit = 4, kInstantBit = 8;

struct Anchors {
    size_t spatialState;
    size_t rangeCompare;
    size_t limitSelect;
    size_t candidateDistance;
    size_t leashSelect;
    size_t rangeStatusCallTarget;
    size_t enterIndexedState;
    size_t pullCompare;
    size_t timedStates;
    size_t activationContext;
    size_t activationBranch;
    size_t activationCallTarget;
    size_t externalFade;
    size_t reelAdd;
    size_t reelStore;
    size_t reelDuration;
    size_t propellAdd;
    size_t propellStore;
    size_t propellDuration;
    size_t angularMultiply;
    size_t angularApply;
    size_t ordinaryCall;
    size_t alternateCall;
    size_t alternateFlagTest;
    size_t ignoredArguments;
    std::array<size_t, 3> variables;
    std::array<size_t, 3> scalarStores;
    uint32_t fadeClock;
    size_t catchUpdate;
    size_t alternateFlag;
    size_t surfaceCommit;
    size_t surfaceCommitCall;
};

inline native::Binding Scalar(const native::Image& image, size_t instruction, size_t displacement) {
    const size_t field = instruction + displacement;
    if (!image.Code(field, sizeof(int32_t))) return {};
    const auto target = DecodeRelative(field, image.bytes + field);
    return {1, instruction, target, target % alignof(float) == 0 && image.Data(target, sizeof(float))};
}

inline native::CodePatch ScalarOperand(const native::Image& image, native::Binding binding, size_t displacement,
                                       size_t stock, size_t configured) {
    native::CodePatch patch{};
    patch.offset = binding.instruction + displacement;
    patch.size = sizeof(int32_t);
    patch.binding = binding;
    patch.binding.valid = false;
    const auto encoded = static_cast<int64_t>(configured) - static_cast<int64_t>(patch.offset + patch.size);
    if (!binding.valid || !image.Code(patch.offset, patch.size) || encoded < INT32_MIN || encoded > INT32_MAX) return patch;
    std::memcpy(patch.original.data(), image.bytes + patch.offset, patch.size);
    const auto replacement = static_cast<int32_t>(encoded);
    std::memcpy(patch.patch.data(), &replacement, patch.size);
    patch.canRestore = DecodeRelative(patch.offset, patch.original.data()) == stock;
    patch.binding.valid = patch.canRestore;
    return patch;
}

inline native::CodePatch Branch(const native::Image& image, size_t instruction, size_t offset, size_t width) {
    native::CodePatch branch{};
    if (!image.Code(offset, width)) return branch;
    branch.offset = offset;
    branch.size = width;
    std::memcpy(branch.original.data(), image.bytes + offset, width);
    if (width == 6) {
        branch.canRestore = branch.original[0] == 0x0F && branch.original[1] == 0x86;
        branch.patch.fill(0x90);
    } else {
        branch.canRestore = branch.original[0] == 0x76;
        branch.patch = {0xEB, branch.original[1]};
    }
    branch.binding = {1, instruction, 0, branch.canRestore};
    return branch;
}

inline size_t ObservedCallTarget(const Plan& plan, size_t instruction) {
    const auto* call = ObservedBytes(plan, instruction, 5);
    return call && call[0] == 0xE8 ? DecodeRelative(instruction + 1, call + 1) : SIZE_MAX;
}

inline bool ProveInitializers(const native::Image& image, const Owners& owners, Plan& plan,
                              const std::array<size_t, 3>& variables, const std::array<size_t, 3>& writers) {
    // The nearest audited GlobalVariableFloat objects are 0x50 bytes apart.
    constexpr size_t maxObjectSpan = 0x50;
    constexpr size_t directSpan = 47, storeWidth = 8;
    constexpr uint8_t subtractKey[] = {0x44, 0x2B, 0x05}; // sub r8d, dword ptr [rip+disp32]
    constexpr uint8_t load[] = {0xC5, 0xFA, 0x10, 0x05};
    constexpr uint8_t store[] = {0xC5, 0xFA, 0x11, 0x05};
    constexpr uint8_t constructorArg[] = {0x88, 0x5C, 0x24, 0x20};
    constexpr uint8_t constructorUnwind[] = {0x11, 0x0C, 0x04, 0x00};
    constexpr uint8_t objectLea[] = {0x48, 0x8D, 0x0D};
    constexpr uint8_t vptrLea[] = {0x48, 0x8D, 0x05};
    constexpr uint8_t vptrStore[] = {0x48, 0x89, 0x05};
    constexpr uint32_t stock[] = {0x43800000, 0x41A00000, 0x42200000}; // 256, 20, 40
    constexpr uint32_t keys[] = {0x8A220E76, 0x6DCE9B68, 0x2B0F7180};
    const std::array globals{plan.bindings.range.target, plan.bindings.limit.target, plan.bindings.pull.target};
    if (globals[0] < variables[0]) return false;
    const size_t scalarOffset = globals[0] - variables[0];
    if (scalarOffset < sizeof(uintptr_t) || scalarOffset > maxObjectSpan - sizeof(float) ||
        scalarOffset % alignof(float)) return false;

    size_t commonCtor = 0, commonVtable = 0;
    for (size_t i = 0; i < variables.size(); ++i) {
        const auto variable = variables[i];
        const auto writer = writers[i];
        if (variable % alignof(uintptr_t) || globals[i] < variable ||
            globals[i] - variable != scalarOffset ||
            !image.Data(variable, scalarOffset + sizeof(float)) || writer < directSpan ||
            !image.Code(writer - directSpan, directSpan + storeWidth)) return false;

        // Only the limit writer has a second audited form. The seven-byte
        // subtraction ends immediately before the common object LEA.
        const auto* bytes = image.bytes + writer;
        const bool splitKey = i == 1 && !std::memcmp(bytes - 42, subtractKey, sizeof(subtractKey));
        const size_t beforeStore = directSpan + (splitKey ? 7 : 0);
        if (writer < beforeStore) return false;
        const auto start = writer - beforeStore;
        const auto* owner = owners.Find(start, beforeStore + storeWidth);
        if (!owner || !image.Readable(owner->unwind, sizeof(constructorUnwind)) ||
            image.Code(owner->unwind, sizeof(constructorUnwind)) ||
            image.Data(owner->unwind, sizeof(constructorUnwind)) ||
            std::memcmp(image.bytes + owner->unwind, constructorUnwind, sizeof(constructorUnwind))) return false;

        const auto* context = image.bytes + start;
        uint32_t key = 0;
        std::memcpy(&key, context + 8, sizeof(key));
        if (splitKey) {
            // The unaligned 4090 operand lives in executable image space.
            // Pin both inputs, prove the resulting key and recheck the operand on retry.
            const auto operand = DecodeRelative(writer - 39, bytes - 39);
            uint32_t subtrahend = 0;
            if (key != 0xC4107203U || context[4] != 0x31 ||
                !image.Code(operand, sizeof(subtrahend)) || !image.Readable(operand, sizeof(subtrahend)))
                return false;
            std::memcpy(&subtrahend, image.bytes + operand, sizeof(subtrahend));
            key -= subtrahend;
            saf_adaptive::AddWitness(plan, operand, image.bytes + operand, sizeof(subtrahend), kRangeBit);
        }
        if (std::memcmp(context, constructorArg, sizeof(constructorArg)) ||
            (context[4] != 0x33 && context[4] != 0x31) || context[5] != 0xD2 ||
            context[6] != 0x41 || context[7] != 0xB8 || key != keys[i] ||
            std::memcmp(bytes - 35, objectLea, sizeof(objectLea)) ||
            DecodeRelative(writer - 32, bytes - 32) != variable ||
            bytes[-28] != 0xE8 || bytes[-23] != 0x90 ||
            std::memcmp(bytes - 22, vptrLea, sizeof(vptrLea)) ||
            std::memcmp(bytes - 15, vptrStore, sizeof(vptrStore)) ||
            DecodeRelative(writer - 12, bytes - 12) != variable ||
            std::memcmp(bytes - 8, load, sizeof(load)) ||
            std::memcmp(bytes, store, sizeof(store)) ||
            DecodeRelative(writer + 4, bytes + 4) != globals[i]) return false;

        const auto seed = DecodeRelative(writer - 4, bytes - 4);
        const auto vtable = DecodeRelative(writer - 19, bytes - 19);
        const auto ctor = DecodeRelative(writer - 27, bytes - 27);
        if (i == 0) {
            const auto* callee = owners.Find(ctor, 1);
            if (!callee || callee->begin != ctor) return false;
            commonCtor = ctor;
            commonVtable = vtable;
        } else if (ctor != commonCtor || vtable != commonVtable) {
            return false;
        }
        if (!image.Readable(seed, sizeof(uint32_t)) || image.Code(seed, sizeof(uint32_t)) ||
            image.Data(seed, sizeof(uint32_t)) || !image.Readable(vtable, sizeof(uintptr_t)) ||
            image.Code(vtable, sizeof(uintptr_t)) || image.Data(vtable, sizeof(uintptr_t))) return false;
        uint32_t bits = 0;
        std::memcpy(&bits, image.bytes + seed, sizeof(bits));
        if (bits != stock[i]) return false;

        const unsigned mask = i == 2 ? kPullBit : kRangeBit;
        owners.Record(plan, *owner, mask);
        saf_adaptive::AddWitness(plan, start, context, beforeStore + storeWidth, mask);
        saf_adaptive::AddWitness(plan, owner->unwind, image.bytes + owner->unwind, sizeof(constructorUnwind), mask);
        saf_adaptive::AddWitness(plan, seed, image.bytes + seed, sizeof(uint32_t), mask);
    }
    return true;
}

inline bool ProveClockOperands(const native::Image& image, size_t add, size_t store,
                               size_t clock, uint32_t offset) {
    if (clock >= 2 || !offset || offset > INT32_MAX || offset % alignof(float)) return false;
    const auto width = clock_acceleration::Width(clock);
    if (!image.Code(add, 2 * width) || store != add + width) return false;
    const auto expectedAdd = clock_acceleration::AddBytes(clock, offset);
    const auto expectedStore = clock_acceleration::StoreBytes(clock, offset);
    return !std::memcmp(image.bytes + add, expectedAdd.data(), width) &&
        !std::memcmp(image.bytes + store, expectedStore.data(), width);
}

inline size_t DirectCallTarget(const native::Image& image, size_t site) {
    if (!image.Code(site, 5) || image.bytes[site] != 0xE8) return SIZE_MAX;
    return DecodeRelative(site + 1, image.bytes + site + 1);
}

inline bool ProveCandidateCaller(const native::Image& image, const Owners& owners, Plan& plan,
                                 const Anchors& a, const saf_adaptive::RuntimeOwner& candidate) {
    const auto* caller = owners.Find(a.catchUpdate, 0x6F);
    if (!caller || caller->begin != a.catchUpdate) return false;
    constexpr uint8_t args[] = {0x48, 0x8B, 0xCE};
    const auto call = a.catchUpdate + 0x6A;
    if (std::memcmp(image.bytes + call - sizeof(args), args, sizeof(args)) ||
        DirectCallTarget(image, call) != candidate.begin) return false;
    owners.Record(plan, *caller, kRangeBit);
    saf_adaptive::AddWitness(plan, call - sizeof(args), image.bytes + call - sizeof(args), sizeof(args) + 5, kRangeBit);
    return true;
}

inline Plan Resolve(const native::Image& image, const Anchors& a) {
    using namespace saf_adaptive;

    Plan plan;
    if (!image.bytes || image.code.empty()) return plan;

    auto& n = plan.bindings;
    plan.refusal = "malformed or ambiguous native exception table";
    Owners owners(image);
    if (!owners.Read()) return plan;

    plan.refusal = "range or pull CDAL operands disagree with the native scalars";
    n.range = Scalar(image, a.rangeCompare, 4);
    n.limit = Scalar(image, a.limitSelect, 3);
    n.pull = Scalar(image, a.pullCompare, 4);
    if (!n.range.valid || !n.limit.valid || !n.pull.valid ||
        n.range.target == n.limit.target || n.pull.target == n.range.target || n.pull.target == n.limit.target)
        return plan;
    const native::Binding limitSelect{1, a.limitSelect, 0, true};
    const native::Binding candidate{1, a.candidateDistance, 0, true};
    const native::Binding leash{1, a.leashSelect, 0, true};
    n.scopedRange = {
        ScalarOperand(image, limitSelect, 3, n.limit.target, n.range.target),
        ScalarOperand(image, candidate, 4, n.limit.target, n.range.target),
        ScalarOperand(image, leash, 3, n.limit.target, n.range.target),
        ScalarOperand(image, n.range, 4, n.range.target, n.range.target),
        ScalarOperand(image, limitSelect, 10, n.range.target, n.range.target),
        ScalarOperand(image, leash, 10, n.range.target, n.range.target),
    };
    n.scopedPull = ScalarOperand(image, n.pull, 4, n.pull.target, n.pull.target);

    plan.refusal = "native range, limit or pull constructor changed";
    if (!ProveInitializers(image, owners, plan, a.variables, a.scalarStores)) return plan;

    plan.refusal = "native range or pull owner changed";
    const auto* range = owners.Prove(plan, a.rangeCompare, kRange, kRangeBit);
    if (!range || range->begin != a.spatialState || owners.Find(a.limitSelect, 25) != range ||
        ObservedTarget(plan, range->begin + 0xA8) != a.rangeStatusCallTarget ||
        !owners.Prove(plan, a.rangeStatusCallTarget, kRangeStatusSlot, kRangeBit) ||
        !owners.Prove(plan, a.leashSelect, kLeash, kRangeBit)) return plan;
    const auto* candidateOwner = owners.Prove(plan, a.candidateDistance, kCandidate, kRangeBit);
    if (!candidateOwner || !ProveCandidateCaller(image, owners, plan, a, *candidateOwner)) return plan;
    const auto* pull = owners.Prove(plan, a.pullCompare, kPull, kPullBit);
    if (!pull || pull->begin != a.enterIndexedState) return plan;
    const auto originalMatches = [&](const native::CodePatch& patch) {
        if (!patch.binding.valid || !patch.canRestore) return false;
        const auto* captured = ObservedBytes(plan, patch.offset, patch.size);
        return captured && !std::memcmp(captured, patch.original.data(), patch.size);
    };
    if (!std::all_of(n.scopedRange.begin(), n.scopedRange.end(), originalMatches) ||
        !originalMatches(n.scopedPull)) return plan;

    plan.refusal = "activation branch, native callee or clock owner changed";
    if (a.activationBranch != a.activationContext + 3 ||
        !ProveClockOperands(image, a.reelAdd, a.reelStore, 0, a.fadeClock) ||
        !ProveClockOperands(image, a.propellAdd, a.propellStore, 1, a.fadeClock)) return plan;
    n.activation = Branch(image, a.activationContext, a.activationBranch, 6);
    n.reel = Branch(image, a.reelDuration, a.reelDuration + 5, 2);
    n.propell = Branch(image, a.propellDuration, a.propellDuration + 25, 2);
    n.clock = {native::Binding{1, a.reelAdd, 0, true}, native::Binding{1, a.propellAdd, 0, true}};
    n.clockElapsedOffset = a.fadeClock;
    // The unchanged whole-owner proofs still guard the adjacent duration,
    // mode and live-input fields. They do not move just because CDAL's clock does.
    n.clockMemberShift = native::kShiftedClockMembers;

    const auto* activation = owners.Prove(plan, a.activationContext, kActivation, kInstantBit);
    const auto* reel = owners.Prove(plan, a.reelAdd, kReel, kInstantBit);
    const auto* surface = owners.Find(a.surfaceCommit, 1);
    const auto* propell = owners.Prove(plan, a.propellAdd, kPropellClock, kInstantBit);
    const auto* duration = owners.Prove(plan, a.propellDuration, kPropellDuration, kInstantBit);
    // The r42 mask includes the clock functions before the activation callee.
    if (!activation || activation->begin != a.timedStates || !originalMatches(n.activation) ||
        ObservedTarget(plan, a.activationBranch + 2) != activation->begin + 0xBC ||
        ObservedCallTarget(plan, a.activationContext + 27) != a.activationCallTarget ||
        !owners.Prove(plan, a.activationCallTarget, kActivationCall, kInstantBit) ||
        !reel || reel->begin != a.externalFade || owners.Find(a.reelDuration, 23) != reel ||
        owners.Find(a.reelStore, clock_acceleration::Width(0)) != reel ||
        !surface || surface->begin != a.surfaceCommit || a.surfaceCommitCall != reel->begin + 0x198 ||
        owners.Find(a.surfaceCommitCall, 5) != reel ||
        ObservedCallTarget(plan, a.surfaceCommitCall) != a.surfaceCommit ||
        !propell || owners.Find(a.propellStore, clock_acceleration::Width(1)) != propell ||
        !duration || propell->end != duration->begin ||
        !originalMatches(n.reel) || !originalMatches(n.propell)) return plan;

    plan.refusal = "native StraightPull helper, callers or quaternion contract changed";
    constexpr size_t firstArguments = sizeof(straight_pull_angular::kFirstArguments);
    if (a.angularApply != a.angularMultiply + sizeof(straight_pull_angular::kOriginal) ||
        a.ordinaryCall < firstArguments) return plan;
    const auto* helper = owners.Prove(plan, a.angularMultiply, kAngular, kStraightBit);
    const auto* callers = owners.Prove(plan, a.ordinaryCall - firstArguments, kSelected, kStraightBit);
    if (!helper || !callers ||
        !owners.Prove(plan, a.ignoredArguments, kIgnored, kStraightBit) ||
        !owners.Prove(plan, ObservedCallTarget(plan, a.angularApply + 5), kQuaternion, kStraightBit) ||
        ObservedCallTarget(plan, a.ordinaryCall) != helper->begin ||
        ObservedCallTarget(plan, a.ignoredArguments + 18) != helper->begin) return plan;

    // The public sibling call and flag test must be in the verified caller.
    // The zero-flag branch skips the alternate correction loop.
    constexpr uint8_t gatePrefix[] = {0x80, 0x3D};
    constexpr uint8_t gateTail[] = {0x00, 0x0F, 0x84};
    constexpr uint8_t arguments[] = {0x4C, 0x8D, 0x4F, 0x50, 0x4C, 0x8D, 0x87, 0xA0, 0, 0, 0,
                                     0x48, 0x8B, 0xD7, 0xC4, 0xC1, 0x78, 0x28, 0xC0};
    constexpr uint8_t loopTail[] = {0x48, 0x83, 0xEB, 0x01, 0x75, 0xC7};
    const auto correction = a.alternateCall;
    const auto gate = a.alternateFlagTest;
    constexpr size_t gateWidth = 13;
    constexpr size_t callWidth = 5;
    const auto matches = [&](size_t at, const auto& bytes) {
        const auto* actual = ObservedBytes(plan, at, sizeof(bytes));
        return actual && std::memcmp(actual, bytes, sizeof(bytes)) == 0;
    };
    if (gate < a.ordinaryCall + callWidth + sizeof(loopTail) ||
        correction < gate + gateWidth + sizeof(arguments) ||
        owners.Find(gate, gateWidth) != callers ||
        owners.Find(correction - sizeof(arguments), sizeof(arguments) + callWidth + sizeof(loopTail)) != callers ||
        !matches(gate, gatePrefix) || !matches(gate + 6, gateTail) ||
        ObservedTarget(plan, gate + 2) != a.alternateFlag - 1 ||
        !matches(a.ordinaryCall - sizeof(arguments), arguments) ||
        !matches(correction - sizeof(arguments), arguments) ||
        !matches(a.ordinaryCall + callWidth, loopTail) || !matches(correction + callWidth, loopTail) ||
        ObservedCallTarget(plan, correction) != helper->begin ||
        owners.Find(a.ignoredArguments, 23) == callers) return plan;
    const auto skipCorrection = ObservedTarget(plan, gate + 9);
    if (skipCorrection < correction + callWidth + sizeof(loopTail) ||
        owners.Find(skipCorrection, 1) != callers) return plan;

    plan.angularSite = a.angularMultiply;
    plan.selectedReturns = {a.ordinaryCall + callWidth, correction + callWidth};
    plan.refusal = nullptr;
    return plan;
}

} // namespace saf_core
