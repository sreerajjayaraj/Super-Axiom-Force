// Included after the unified targeting callbacks and native witnesses.
std::atomic<bool> g_traceHooksReady{false};
std::atomic<bool> g_obstacleHooksReady{false};
// Published once by the worker. Keep trampolines for the lifetime of the pinned ASI.
using Hook = std::unique_ptr<saf_hooks::MidHook>;
std::vector<Hook>* g_targetHooks=nullptr;
std::vector<Hook>* g_obstacleHooks=nullptr;
Hook* g_stallHook=nullptr;

template<class T> T Arg(uintptr_t value) {
    return static_cast<T>(value);
}
template<> void* Arg<void*>(uintptr_t value) { return reinterpret_cast<void*>(value); }
template<> const void* Arg<const void*>(uintptr_t value) { return reinterpret_cast<const void*>(value); }

template<size_t index, class T> T Arg(const saf_hooks::Context& context) {
    if constexpr (index<4) {
        if constexpr (std::is_same_v<T,float>) {
            const saf_hooks::Xmm* registers[]={&context.xmm0,&context.xmm1,&context.xmm2,&context.xmm3};
            return registers[index]->f32[0];
        } else {
            const uintptr_t registers[]={context.rcx,context.rdx,context.r8,context.r9};
            return Arg<T>(registers[index]);
        }
    } else {
        // At the original call site, the caller's shadow space starts at RSP.
        T value{};
        std::memcpy(&value,reinterpret_cast<const void*>(context.rsp+index*sizeof(uintptr_t)),sizeof(T));
        return value;
    }
}

template<class R,class... A,size_t... I>
void Invoke(saf_hooks::Context& context,R(*callback)(A...),std::index_sequence<I...>) {
    if constexpr (std::is_same_v<R,void>) callback(Arg<I,A>(context)...);
    else if constexpr (std::is_same_v<R,bool>) {
        const auto result=callback(Arg<I,A>(context)...);
        context.rax=(context.rax&~uintptr_t{0xFF})|static_cast<uintptr_t>(result);
    } else {
        static_assert(std::is_pointer_v<R>);
        context.rax=reinterpret_cast<uintptr_t>(callback(Arg<I,A>(context)...));
    }
}

template<Role call,class R,class... A>
void Invoke(saf_hooks::Context& context,R(*target)(A...)) {
    Invoke(context,target,std::index_sequence_for<A...>{});
    context.rip=TargetAddress(call)+5;
}

template<Role call,auto callback>
void TraceCall(saf_hooks::Context& context) {
    if (g_traceHooksReady.load(std::memory_order_acquire)) Invoke<call>(context,callback);
}

// The native vzeroupper immediately before the reset CALL still executes.
void TraceResetCall(saf_hooks::Context& context) {
    if (!g_traceHooksReady.load(std::memory_order_acquire)) return;
    const auto flag=*reinterpret_cast<const uint8_t*>(context.rbp+0x67);
    TracePreQueryReset(reinterpret_cast<void*>(context.rcx),flag);
    context.rip=TargetAddress(Role::ResetCall)+5;
}

constexpr uintptr_t kZeroFlag=0x40;
void MarkResetDecision(saf_hooks::Context& context) {
    // At the JE, the register context holds the exact flags from the native CMP.
    if (g_traceHooksReady.load(std::memory_order_acquire) && !(context.rflags&kZeroFlag))
        *reinterpret_cast<uint8_t*>(context.rbp+0x67)=axiom::trace::kActorResetMarker;
}

saf_hooks::Image GameImage() {
    return {g.game,g.size};
}

template<class Checks>
bool VerifyWitnesses(const Checks& roles) {
    for (const auto role : roles) {
        const auto check=TraceWitness(role);
        const auto address = reinterpret_cast<uintptr_t>(check.address);
        const auto rva = address >= g.game ? address - g.game : 0;
        if (!saf_hooks::Executable(GameImage(), address, check.size)) {
            TraceRefusal("native-witness-page", rva, static_cast<DWORD>(check.size));
            return false;
        }
        if (std::memcmp(check.address, check.expected, check.size)) {
            TraceRefusal("native-witness-bytes", rva, static_cast<DWORD>(check.size));
            return false;
        }
    }
    return true;
}

bool PrepareTrace(std::vector<Hook>& hooks,Role site,Role witness,
                  size_t width,saf_hooks::MidHookFn callback) {
    const auto check=TraceWitness(witness);
    const auto address=TargetAddress(site);
    const auto start=reinterpret_cast<uintptr_t>(check.address);
    if (!address || address<start || address-start>check.size ||
        width>check.size-(address-start) || !VerifyWitnesses(std::array{witness})) return false;
    auto hook=saf_hooks::Prepare(GameImage(),address,{check.expected+(address-start),width},callback);
    if (!hook) {
        TraceRefusal("cdal-prepare",address-g.game);
        return false;
    }
    hooks.push_back(std::move(hook));
    return true;
}

bool EnableTraceGroup(std::vector<Hook>& hooks) {
    for (const auto& hook:hooks) {
        if (saf_hooks::Enable(GameImage(),*hook)) continue;
        TraceRefusal("cdal-enable",hook->target_address()-g.game);
        for (const auto& prepared:hooks) prepared->reset();
        return false;
    }
    return true;
}

void ObserveObstacle(saf_hooks::Context& context) {
    if (g_obstacleHooksReady.load(std::memory_order_acquire))
        Invoke<Role::ObstacleCall>(context,TraceObstacleCorrection);
}

template<class T> bool ReadGateValue(uintptr_t address,T& value) {
    const auto error=GetLastError();
    const bool read=Get(address,value);
    SetLastError(error);
    return read;
}

template<ObstaclePathStage stage> void ObstacleGate(saf_hooks::Context& context) {
    if (!g_obstacleHooksReady.load(std::memory_order_acquire)) return;
    uint8_t nativeFlag=0;
    if (!ReadGateValue(TargetAddress(Role::NativeObstacleFlag),nativeFlag)) return;
    if (nativeFlag) {
        context.rflags&=~kZeroFlag;
        return;
    }
    context.rflags|=kZeroFlag;
    const auto owner=g_obstacleOwner.load(std::memory_order_acquire);
    if (!owner) return;
    uintptr_t actor=0;
    if constexpr (stage==ObstaclePathStage::Correction) ReadGateValue(context.rdi+0x20,actor);
    else if constexpr (stage==ObstaclePathStage::Basis) actor=context.rsi;
    else if constexpr (stage==ObstaclePathStage::Length) actor=context.rbx;
    else ReadGateValue(context.r13+8,actor);
    if (actor!=owner) return;
    if constexpr (stage==ObstaclePathStage::Correction) g_obstacleGateEntries.fetch_add(1,std::memory_order_relaxed);
    else if constexpr (stage==ObstaclePathStage::Basis) {
        uint32_t waypoints=0;
        if (ReadGateValue(context.rbx+CatchMembers().waypoints,waypoints) && waypoints)
            g_obstacleWaypointReads.fetch_add(1,std::memory_order_relaxed);
    }
    context.rflags&=~kZeroFlag;
}

bool InstallObstacleHooks() {
    const std::array checks{
        Role::WaypointQuaternion,
        Role::WaypointBasisOwner,
        Role::WaypointBasisLookup,
        Role::WaypointLengthOwner,
        Role::WaypointLengthLookup,
        Role::WaypointDisplayOwner,
        Role::WaypointDisplayLookup,
    };
    if (!VerifyWitnesses(checks)) return false;
    auto hooks=std::make_unique<std::vector<Hook>>();
    if (!PrepareTrace(*hooks,Role::ObstacleCall,Role::ObstacleCallContext,5,ObserveObstacle)) return false;
    struct Gate { Role branch, witness; saf_hooks::MidHookFn callback; };
    constexpr Gate gates[]{
        {Role::ObstacleCorrectionBranch,Role::ObstacleCorrectionFlagTest,ObstacleGate<ObstaclePathStage::Correction>},
        {Role::WaypointBasisBranch,Role::WaypointBasisFlagTest,ObstacleGate<ObstaclePathStage::Basis>},
        {Role::WaypointLengthBranch,Role::WaypointLengthFlagTest,ObstacleGate<ObstaclePathStage::Length>},
        {Role::WaypointDisplayBranch,Role::WaypointDisplayFlagTest,ObstacleGate<ObstaclePathStage::Display>},
    };
    for (const auto& gate:gates)
        if (!PrepareTrace(*hooks,gate.branch,gate.witness,6,gate.callback)) return false;
    g_obstacleHooks=hooks.release();
    return EnableTraceGroup(*g_obstacleHooks);
}

void ObserveStall(saf_hooks::Context& context) {
    if (g_stallReady.load(std::memory_order_acquire))
        Invoke<Role::StallRadialCall>(context,TraceStallRadialStep);
}

bool InstallStallHook() {
    const std::array checks{
        Role::StallRadialCallContext,
        Role::RadialStep,
        Role::StallReelInput,
        Role::TetherReleaseContext,
        Role::TetherRelease,
    };
    if (!VerifyWitnesses(checks)) return false;
    std::vector<Hook> hooks;
    if (!PrepareTrace(hooks,Role::StallRadialCall,Role::StallRadialCallContext,5,ObserveStall))
        return false;
    g_stallHook=new Hook(std::move(hooks.front()));
    return saf_hooks::Enable(GameImage(),**g_stallHook);
}

TraceInstall InstallTargetTrace() {
    const auto game=g.game;
#ifdef SAF_MAPPED_IMAGE_TESTING
    const auto pointerBase=g_fixturePreferredBase;
#else
    const auto pointerBase=game;
#endif
    if (!saf_cdal::Available(saf_cdal::Group::Targeting)) return TraceRefusal("cdal-targeting-ids");
    if (!g_nativeRoles.Initialize(game,g.size,pointerBase))
        return TraceRefusal("native-role-contract",0,static_cast<DWORD>(g_nativeRoles.FailedRole()));
    if (!g_catchRange.Configure(g_nativeRoles))
        return TraceRefusal("native-range-contract");
    Log("Axiom CDAL native contracts verified for targeting, range, obstacles and tether release.");
    const std::array checks{
        Role::CatchUpdate, Role::Primary,
        Role::CatchControl,
        Role::Ray, Role::Sweep,
        Role::CandidateConvert,
        Role::CandidateFields, Role::CandidateBodyStore,
        Role::SurfaceQuery,
        Role::SurfaceQueryTransfer,
        Role::SurfaceQueryVector,
        Role::SurfaceQueryInit,
        Role::SurfaceQueryAppend,
        Role::RaySort,
        Role::RayBodyBranch,
        Role::RayClassifierExit,
        Role::SurfaceQuerySizing,
        Role::RayGrowInlineArgument,
        Role::HitArrayGrowThunk,
        Role::RayGrowInlineCompare,
        Role::RayGrowFreePrevious,
        Role::SurfaceQueryFreeTls,
        Role::AllocatorTls,
        Role::SurfaceQueryFreeAlternate,
        Role::SurfaceQueryFreeMain,
        Role::SurfaceCommit,
        Role::ReelDispatch,
        Role::SurfaceCommitStage,
        Role::SurfaceAttachmentStride,
        Role::SurfaceCommitKind,
        Role::SurfaceCommitDistance,
        Role::CommitAnchor,
        Role::CommitWorldPosition,
        Role::CommitAnchorDistanceInput,
        Role::CastDispatch,
        Role::CastCursorFields,
        Role::CastDescriptor,
        Role::CastWorldTargetIdentity,
        Role::CastWorldHandle,
        Role::CastNormalizeType,
        Role::BodyBackedWorldTarget,
        Role::ActorMode,
        Role::ResetCatchState, Role::ResetStores,
        Role::PrimaryStores, Role::SweepStores,
        Role::SweepCountUse, Role::SweepShape,
        Role::ParentBranch,
        Role::ResetDecision,
        Role::ContextResetChecks,
        Role::ModeFlagInit,
        Role::ModeFlagWithRequest,
        Role::ModeFlagWithoutRequest,
    };
    if (!g_nativeRoles.NativeIdentityCurrent() || !VerifyWitnesses(checks)) return TraceInstall::Refused;
    auto hooks=std::make_unique<std::vector<Hook>>();
    if (!PrepareTrace(*hooks,Role::UpdateACall,Role::UpdateACallContext,5,TraceCall<Role::UpdateACall,TraceUpdate>) ||
        !PrepareTrace(*hooks,Role::UpdateBCall,Role::UpdateBCallContext,5,TraceCall<Role::UpdateBCall,TraceUpdate>) ||
        !PrepareTrace(*hooks,Role::UpdateCCall,Role::UpdateCCallContext,5,TraceCall<Role::UpdateCCall,TraceUpdate>) ||
        !PrepareTrace(*hooks,Role::PrimaryCall,Role::PrimaryCallContext,5,TraceCall<Role::PrimaryCall,TraceTarget>) ||
        !PrepareTrace(*hooks,Role::RayCall,Role::RayCallContext,5,TraceCall<Role::RayCall,TraceDispatch>) ||
        !PrepareTrace(*hooks,Role::SweepCall,Role::SweepCallContext,5,TraceCall<Role::SweepCall,TraceSweep>) ||
        !PrepareTrace(*hooks,Role::ResetCall,Role::ResetCallContext,5,TraceResetCall) ||
        !PrepareTrace(*hooks,Role::ExternalResetCall,Role::ExternalResetCallContext,5,TraceCall<Role::ExternalResetCall,TraceExternalReset>) ||
        !PrepareTrace(*hooks,Role::CandidateConvertCall,Role::CandidateConvertCallContext,5,TraceCall<Role::CandidateConvertCall,TraceCandidateConvert>) ||
        !PrepareTrace(*hooks,Role::SurfaceCommitCall,Role::SurfaceCommitCallContext,5,TraceCall<Role::SurfaceCommitCall,TraceSurfaceCommit>) ||
        !PrepareTrace(*hooks,Role::CommitAnchorCall,Role::CommitAnchorCallContext,5,TraceCall<Role::CommitAnchorCall,TraceCommitAnchor>) ||
        !PrepareTrace(*hooks,Role::CastSurfaceCall,Role::CastSurfaceCallContext,5,TraceCall<Role::CastSurfaceCall,TraceCastSurface>) ||
        !PrepareTrace(*hooks,Role::ResetBranch,Role::ResetDecision,6,MarkResetDecision)) return TraceInstall::Refused;

    g_traceTls=TlsAlloc();
    g_commitTls=TlsAlloc();
    if (g_traceTls==TLS_OUT_OF_INDEXES || g_commitTls==TLS_OUT_OF_INDEXES) {
        if (g_traceTls!=TLS_OUT_OF_INDEXES) TlsFree(g_traceTls);
        if (g_commitTls!=TLS_OUT_OF_INDEXES) TlsFree(g_commitTls);
        g_traceTls=g_commitTls=TLS_OUT_OF_INDEXES;
        return TraceRefusal("tls",0,GetLastError());
    }
    g_targetHooks=hooks.release();
    if (!EnableTraceGroup(*g_targetHooks)) return TraceInstall::Refused;

    const bool allHits=VerifyWitnesses(std::array{Role::AllHitsDispatch,Role::AllHitsConstructor,Role::CollectorMerge});
    g_allHitsCollectorReady.store(allHits,std::memory_order_release);
    Log(allHits?"Native all-hits camera collector verified for grid-only targets.":
                "Native all-hits camera collector unavailable; standard targeting retained.");
    g_obstaclePathReady=saf_cdal::Available(saf_cdal::Group::Obstacles) && InstallObstacleHooks();
    g_obstacleHooksReady.store(g_obstaclePathReady,std::memory_order_release);
    Log(g_obstaclePathReady
        ?"Straight Pull native obstacle path ready: solver, waypoint basis, rope length and display."
        :"Straight Pull native obstacle path refused; player obstacle override inactive.");
    const bool stallReady=g_obstaclePathReady && saf_cdal::Available(saf_cdal::Group::Stall) && InstallStallHook();
    g_stallReady.store(stallReady,std::memory_order_release);
    Log(stallReady
        ?"Straight Pull stalled-tether release ready (native release, active pull only)."
        :"Straight Pull stalled-tether release unavailable.");
    g_traceHooksReady.store(true,std::memory_order_release);
    return TraceInstall::Installed;
}
