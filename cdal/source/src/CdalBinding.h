#pragma once

#include <Windows.h>
#include <cdal/cdal.hpp>
#include <cdal/hooks.hpp>
#include <cdal/ids.hpp>
#include "SafIdentity.h"

#include <array>
#include <span>

namespace saf_cdal {
inline constexpr auto kOwner = saf_identity::MenuName;
namespace ids = cdal::ids;
namespace remote = ids::ClientRemoteCatchActorComponent;
namespace aerial = ids::AerialManeuver;
namespace fade = ids::IndexedFadeState;

enum class Group { Range, Pull, Straight, Instant, Targeting, Obstacles, Stall, Count };

inline cdal::Feature& GroupFeature(const Group group) {
    static auto* const features = new cdal::Feature[static_cast<std::size_t>(Group::Count)]{
        {kOwner, "Scoped acquisition range"},
        {kOwner, "Scoped pull speed"},
        {kOwner, "Straight Pull"},
        {kOwner, "Instant Axiom"},
        {kOwner, "Crosshair targeting and catch range"},
        {kOwner, "Straight Pull obstacle correction"},
        {kOwner, "Stalled tether release"},
    };
    return features[static_cast<std::size_t>(group)];
}

inline std::array<bool, static_cast<std::size_t>(Group::Count)> ready{};
inline bool Available(const Group group) { return ready[static_cast<std::size_t>(group)]; }

inline std::uintptr_t ExactAddress(std::uint32_t id) {
    return cdal_build_supports(id, 0) ? cdal::address(id) : 0;
}

inline bool Open(std::string& reason, cdal::Options options = {}) {
    ready.fill(false);
    options.allow_scan = false;
    if (!cdal::init(options)) {
        reason = cdal::last_error();
        return false;
    }
    if (!cdal_build_matched()) {
        reason = "exact public CDAL data unavailable for this executable";
        return false;
    }

    // Scoped acquisition range
    ready[0] = GroupFeature(Group::Range).require({ids::ClientRemoteCatchActorComponent::UpdateSpatialState,
        ids::ClientRemoteCatchActorComponent::UpdateSpatialState_ThresholdCompare,
        ids::ClientRemoteCatchActorComponent::UpdateSpatialState_ConstantSelect,
        ids::RemoteCatchFunctions::EvaluatePositionAndState_StateConstant, ids::ReadLockScope::Acquire,
        ids::pa::ClientRemoteCatchActorComponent::Slot33, cdal::ids::ClientRemoteCatchActorComponent::CandidateDistance_Compare,
        ids::pa::GlobalVariableFloat::Instance_8A220E76, ids::pa::GlobalVariableFloat::Instance_6DCE9B68,
        ids::pa::GlobalVariableFloat::Instance_8A220E76_CtorValueStore, ids::pa::GlobalVariableFloat::Instance_6DCE9B68_CtorValueStore});
    // Scoped pull speed
    ready[1] = GroupFeature(Group::Pull).require({ids::ClientRemoteCatchActorComponent::EnterIndexedState5,
        ids::ClientRemoteCatchActorComponent::EnterIndexedState5_ThresholdCompare, ids::pa::GlobalVariableFloat::Instance_2B0F7180,
        ids::pa::GlobalVariableFloat::Instance_2B0F7180_CtorValueStore});
    // Straight Pull
    ready[2] = GroupFeature(Group::Straight).require({ids::Unclassified::Site4881, ids::AerialManeuver::UpdateLoopCall,
        ids::Unclassified::CallsAcquireFromSuperAxiomForce24_Read, cdal::ids::AerialManeuver::AngularApply_Call,
        cdal::ids::ClientRemoteCatchActorComponent::NativePathFlag,
        ids::AerialManeuver::AltAngularCorrection_Call,
        ids::AerialManeuver::AltAngularCorrection_FlagTest});
    // Instant Axiom
    ready[3] = GroupFeature(Group::Instant).require({ids::ClientRemoteCatchActorComponent::UpdateTimedStates,
        ids::ClientRemoteCatchActorComponent::UpdateTimedStates_StateCall,
        ids::ClientRemoteCatchActorComponent::UpdateTimedStates_Branch, ids::IndexedFadeState::AdvanceExternalFade,
        ids::IndexedFadeState::AdvanceExternalFade_FadeAdd, ids::IndexedFadeState::AdvanceExternalFade_RatioClamp,
        ids::IndexedFadeState::AdvanceFade_FadeAdd, ids::IndexedFadeState::AdvanceFade_FadeRead,
        ids::pa::ClientRemoteCatchActorComponent::Slot43, cdal::ids::IndexedFadeState::AdvanceExternalFade_ReelClockStore,
        cdal::ids::IndexedFadeState::AdvanceFade_PropellClockStore, cdal::ids::IndexedFadeState::AdvanceExternalFade_SurfaceCommitCall,
        cdal::ids::ClientRemoteCatchActorComponent::SurfaceCommit, cdal::ids::ClientRemoteCatchActorComponent::IndexedFadeClock});
    // Crosshair targeting and catch range
    ready[4] = GroupFeature(Group::Targeting).require({ids::pa::ClientRemoteCatchActorComponent::Slot33,
        ids::pa::ClientRemoteCatchActorComponent::Slot33_Call,
        ids::pa::ClientRemoteCatchActorComponent::Slot33_Call2, ids::pa::ClientRemoteCatchActorComponent::Slot33_Call3,
        ids::ClientRemoteCatchActorComponent::UpdateStateWrapper_ResetBranch,
        ids::ClientRemoteCatchActorComponent::UpdateStateWrapper_ResetCall,
        ids::ClientRemoteCatchActorComponent::UpdateStateWrapper_SpatialStateCall,
        ids::ClientRemoteCatchActorComponent::UpdateSpatialState,
        ids::ClientRemoteCatchActorComponent::UpdateRequestMode1_ShapeQueryCall,
        ids::ClientRemoteCatchActorComponent::UpdateSecondHelper_ScopeResultCheck,
        ids::ClientRemoteCatchActorComponent::UpdateSecondHelper_Id5122Call,
        ids::ClientRemoteCatchActorComponent::UpdateTimedStates, ids::IndexedFadeState::AdvanceExternalFade,
        ids::IndexedFadeState::ExternalFadeFollowup_StateTransformCall, ids::pa::ClientFrameEventRemoteCatch::Slot1,
        ids::ClientFrameEventRemoteCatch::Slot1_ApplyCall, ids::pa::ClientActorManager::UpdateActorPhase,
        ids::pa::ClientRemoteCatchActorComponent::Slot43, ids::Unclassified::KeepTwoHandedWeaponSelectedFunctionA,
        ids::WorldSystem::sInstance, ids::PhysicsQuery::CollectHitsByMode, ids::PhysicsQuery::CollectHitsByMode_RunQueryCall,
        ids::PhysicsQuery::CollectHitsByMode_HitRecordCall, ids::PhysicsQuery::RunQueryFromDescriptor,
        ids::PhysicsQuery::HitToRecord, ids::PhysicsQuery::ShapeBufferQuery, ids::PhysicsQuery::HitRecordArray_Resize,
        ids::PhysicsQuery::HitRecordArray_ResizeInner, ids::FilteredRecordCollector::Construct,
        ids::FilteredRecordCollector::Construct_SelectorInit, ids::FilteredRecordCollector::AddRecord,
        ids::Memory::GetAllocatorInstance, ids::Memory::Free, ids::Memory::FreeClientHeap,
        ids::pa::ClientRemoteCatchActorComponent::Slot40, ids::ReadLockScope::Acquire,
        cdal::ids::IndexedFadeState::AdvanceExternalFade_SurfaceCommitCall, cdal::ids::ClientRemoteCatchActorComponent::SurfaceCommit,
        cdal::ids::ClientRemoteCatchActorComponent::CommitAnchor, cdal::ids::ClientRemoteCatchActorComponent::ResetCatchState,
        cdal::ids::ClientRemoteCatchActorComponent::ResolveBodyBackedWorldTargetOwner, cdal::ids::PhysicsQuery::HitRecordArray_Grow,
        cdal::ids::pa::ClientRemoteCatchActorComponent::vftable, cdal::ids::ClientRemoteCatchActorComponent::CatchRange0_Load,
        cdal::ids::RemoteCatchFunctions::ClampA_DistanceLimit, cdal::ids::RemoteCatchFunctions::ClampB_DistanceLimit,
        cdal::ids::RemoteCatchFunctions::BuildCatchQuery_RangeLoad,
        ids::ClientRemoteCatchActorComponent::Ctor_VptrInit,
        ids::ClientRemoteCatchActorComponent::Dtor_VptrTeardown,
        ids::ClientRemoteCatchActorComponent::UpdateSpatialState_BodyLookupCall,
        ids::ClientRemoteCatchActorComponent::UpdateRequestMode1_BodyLookupCall,
        ids::pa::ClientRemoteCatchActorComponent::Slot33_DispatcherCall,
        ids::pa::ClientFrameEventRemoteCatch::Slot1_DispatcherCall,
        ids::ClientRemoteCatchActorComponent::DispatchCatch_Case5Call,
        cdal::ids::ClientRemoteCatchActorComponent::UpdateSpatialState_RayDescriptorInit,
        cdal::ids::ClientRemoteCatchActorComponent::UpdateSpatialState_RayVectorSetup,
        cdal::ids::ClientRemoteCatchActorComponent::UpdateSpatialState_RayTransferArgSetup,
        cdal::ids::ClientRemoteCatchActorComponent::UpdateSpatialState_RayBodyBranch,
        cdal::ids::ClientRemoteCatchActorComponent::UpdateSpatialState_RayClassifierReturnTest,
        cdal::ids::ClientRemoteCatchActorComponent::UpdateStateWrapper_ResetContextCall,
        cdal::ids::ClientRemoteCatchActorComponent::UpdateStateWrapper_ParentPathArgSetup,
        cdal::ids::ClientRemoteCatchActorComponent::UpdateStateWrapper_ModePredicateWithRequest,
        cdal::ids::ClientRemoteCatchActorComponent::UpdateStateWrapper_ModePredicateNoRequest,
        cdal::ids::ClientRemoteCatchActorComponent::DispatchCatch_CastDescriptorInit,
        cdal::ids::ClientRemoteCatchActorComponent::ResolveBodyBackedWorldTargetOwner_BodyBlock,
        cdal::ids::PhysicsQuery::HitRecordArray_Grow_CapacityCheck,
        cdal::ids::PhysicsQuery::HitRecordArray_Grow_PrevBufferRelease,
        cdal::ids::ClientRemoteCatchActorComponent::UpdateSpatialState_QueryFilterStore,
        cdal::ids::ClientRemoteCatchActorComponent::UpdateRequestMode1_QueryFilterStore,
        cdal::ids::ClientRemoteCatchActorComponent::IndexedCatchPhase,
        cdal::ids::ClientRemoteCatchActorComponent::IndexedCatchStateStride,
        cdal::ids::ClientRemoteCatchActorComponent::AttachmentStride,
        cdal::ids::ClientRemoteCatchActorComponent::AttachmentKind,
        cdal::ids::ClientRemoteCatchActorComponent::AttachmentDistance,
        cdal::ids::ClientRemoteCatchActorComponent::WaypointCount,
        cdal::ids::ClientRoot::ControlContext,
        cdal::ids::ClientControlContext::ControlToken,
        cdal::ids::Actor::ControlToken,
        cdal::ids::Actor::LocalControlFlag,
        cdal::ids::Memory::TlsSharedHeapFlag});
    // Straight Pull obstacle correction
    ready[5] = GroupFeature(Group::Obstacles).require({ids::AerialManeuver::StateFill, ids::AerialManeuver::FillBasis_Call,
        ids::AerialManeuver::Update_ExtraStepFlagTest, ids::AerialManeuver::StateFill_ModeBranch,
        ids::ClientCharacterControlActorComponent::ConditionExtend505,
        ids::ClientCharacterControlActorComponent::ConditionExtend505_DistanceModeBranch,
        ids::ClientRemoteCatchActorComponent::UpdateIndexedSlot,
        ids::ClientRemoteCatchActorComponent::UpdateIndexedSlot_FlagBranch,
        cdal::ids::AerialManeuver::ComputeWaypointQuaternion, cdal::ids::ClientRemoteCatchActorComponent::NativePathFlag});
    // Stalled tether release
    ready[6] = GroupFeature(Group::Stall).require({ids::AerialManeuver::PreStepCall,
        ids::pa::ClientRemoteCatchActorComponent::Slot40, ids::pa::ClientRemoteCatchActorComponent::Slot43,
        cdal::ids::AerialManeuver::RadialTetherStep});

    return true;
}

struct HookSite {
    Group group;
    std::uint32_t id;
};

inline constexpr HookSite kMidSites[]{
    {Group::Straight, cdal::ids::AerialManeuver::AngularApply_Call},
    {Group::Instant, cdal::ids::IndexedFadeState::AdvanceExternalFade_ReelClockStore}, {Group::Instant, cdal::ids::IndexedFadeState::AdvanceFade_PropellClockStore},
    {Group::Targeting, ids::pa::ClientRemoteCatchActorComponent::Slot33_Call},
    {Group::Targeting, ids::pa::ClientRemoteCatchActorComponent::Slot33_Call2},
    {Group::Targeting, ids::pa::ClientRemoteCatchActorComponent::Slot33_Call3},
    {Group::Targeting, remote::UpdateStateWrapper_ResetBranch}, {Group::Targeting, remote::UpdateStateWrapper_ResetCall},
    {Group::Targeting, remote::UpdateStateWrapper_SpatialStateCall}, {Group::Targeting, remote::UpdateRequestMode1_ShapeQueryCall},
    {Group::Targeting, remote::UpdateSecondHelper_Id5122Call}, {Group::Targeting, fade::ExternalFadeFollowup_StateTransformCall},
    {Group::Targeting, ids::ClientFrameEventRemoteCatch::Slot1_ApplyCall},
    {Group::Targeting, ids::PhysicsQuery::CollectHitsByMode_RunQueryCall},
    {Group::Targeting, ids::PhysicsQuery::CollectHitsByMode_HitRecordCall},
    {Group::Targeting, cdal::ids::IndexedFadeState::AdvanceExternalFade_SurfaceCommitCall},
    {Group::Obstacles, aerial::FillBasis_Call}, {Group::Obstacles, aerial::Update_ExtraStepFlagTest},
    {Group::Obstacles, aerial::StateFill_ModeBranch},
    {Group::Obstacles, ids::ClientCharacterControlActorComponent::ConditionExtend505_DistanceModeBranch},
    {Group::Obstacles, remote::UpdateIndexedSlot_FlagBranch}, {Group::Stall, aerial::PreStepCall},
};

inline const HookSite* ResolveMid(const std::uintptr_t address) {
    if (!address) return nullptr;
    for (const auto& site : kMidSites) {
        if (Available(site.group) && address == cdal::address(site.id)) {
            return &site;
        }
    }
    return nullptr;
}

inline bool VerifiedPatchSpan(const std::uintptr_t address, const std::size_t length) {
    struct Operand {
        HookSite site;
        std::size_t displacement;
        std::size_t width;
    };
    static constexpr Operand operands[]{
        {{Group::Range, remote::UpdateSpatialState_ConstantSelect}, 3, 4},
        {{Group::Range, cdal::ids::ClientRemoteCatchActorComponent::CandidateDistance_Compare}, 4, 4},
        {{Group::Range, ids::RemoteCatchFunctions::EvaluatePositionAndState_StateConstant}, 3, 4},
        {{Group::Range, remote::UpdateSpatialState_ThresholdCompare}, 4, 4},
        {{Group::Range, remote::UpdateSpatialState_ConstantSelect}, 10, 4},
        {{Group::Range, ids::RemoteCatchFunctions::EvaluatePositionAndState_StateConstant}, 10, 4},
        {{Group::Pull, remote::EnterIndexedState5_ThresholdCompare}, 4, 4},
        {{Group::Instant, remote::UpdateTimedStates_Branch}, 0, 6},
        {{Group::Targeting, cdal::ids::ClientRemoteCatchActorComponent::CatchRange0_Load}, 0, 8},
        {{Group::Targeting, cdal::ids::RemoteCatchFunctions::ClampA_DistanceLimit}, 0, 8},
        {{Group::Targeting, cdal::ids::RemoteCatchFunctions::ClampB_DistanceLimit}, 0, 8},
        {{Group::Targeting, cdal::ids::RemoteCatchFunctions::BuildCatchQuery_RangeLoad}, 0, 8},
    };
    for (const auto& operand : operands) {
        const auto& site = operand.site;
        if (length != operand.width || !Available(site.group)) continue;
        const auto anchor = cdal::address(site.id);
        if (anchor && address == anchor + operand.displacement) return true;
    }
    return false;
}
}
