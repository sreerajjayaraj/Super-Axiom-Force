#pragma once


using axiom::surface::Point;

using NativeRadialStep=void(*)(void*,float);
using NativeTetherRelease=void(*)(void*,uint8_t,uint8_t,uint8_t,bool);

struct TetherStall {
    uintptr_t actor=0,component=0;
    uint8_t kind=0;
    Point anchor{};
    axiom::stall::MotionWindow motion{};
    bool pending=false,issued=false;
};

struct TetherReleaseEvent {
    uint64_t tick=0;
    float stalledSeconds=0;
    uint8_t before=0,after=255;
};

std::atomic<bool> g_stallReady{false};
SRWLOCK g_stallLock=SRWLOCK_INIT;
TetherStall g_stall{};
TetherReleaseEvent g_tetherReleaseEvent{};

void ClearStalledTether() {
    AcquireSRWLockExclusive(&g_stallLock);
    g_stall={};
    ReleaseSRWLockExclusive(&g_stallLock);
}

void RememberStallAttachment(uintptr_t component,uint8_t lane,uint8_t kind,
                             bool anchorKnown,const Point& anchor) {
    // The stock movement solver reads its rope origin from lane zero.
    if (lane!=0 || !g_stallReady.load(std::memory_order_acquire)) return;
    uintptr_t actor=0;
    const bool valid=anchorKnown && Get(component+8,actor) && actor &&
        std::isfinite(axiom::surface::Length(anchor));
    AcquireSRWLockExclusive(&g_stallLock);
    g_stall={};
    if (valid) {
        g_stall.actor=actor;
        g_stall.component=component;
        g_stall.kind=kind;
        g_stall.anchor=anchor;
    }
    ReleaseSRWLockExclusive(&g_stallLock);
}

bool ActiveTraversalTether(uintptr_t component,uint8_t& phase,uint8_t& kind,uint32_t& waypoints) {
    const auto& layout=CatchMembers();
    return Get(component+layout.phase,phase) && (phase==3 || phase==4) &&
        Get(component+layout.attachmentKind,kind) && (kind==1 || kind==2) &&
        Get(component+layout.waypoints,waypoints);
}

uint64_t StalledTetherTick() {
    return GetTickCount64();
}

void ObserveStallRadialStep(uintptr_t state,float delta) {
    const auto controlled=g_obstacleOwner.load(std::memory_order_acquire);
    uintptr_t actor=0,parts=0,component=0;
    if (!controlled || !Get(state+0x20,actor) || actor!=controlled ||
        !Get(actor+0x68,parts) || !parts || !Get(parts+0x78,component) ||
        !ControlledCatch(component)) return;

    uint8_t phase=0,kind=0;
    uint32_t waypoints=0;
    uint16_t lengthRate=0,reelRate=0;
    std::array<float,6> radial{};
    const bool active=ActiveTraversalTether(component,phase,kind,waypoints) &&
        Get(state+0x28,lengthRate) && Get(state+0x3C,reelRate) &&
        axiom::stall::RetractionRequested(lengthRate,reelRate) &&
        Get(state+0x50,radial);
    const Point position{radial[0]+radial[3],radial[1]+radial[4],radial[2]+radial[5]};
    const auto tick=StalledTetherTick();
    if (!TryAcquireSRWLockExclusive(&g_stallLock)) return;
    if (g_stall.component==component && g_stall.actor==actor && !g_stall.issued)
        g_stall.pending=g_stall.motion.Observe(tick,delta,position,g_stall.anchor,
            active&&kind==g_stall.kind,waypoints);
    ReleaseSRWLockExclusive(&g_stallLock);
}

__declspec(noinline) __declspec(guard(nocf))
void TraceStallRadialStep(void* state,float delta) {
    auto native=reinterpret_cast<NativeRadialStep>(TargetAddress(Role::RadialStep));
    const auto error=GetLastError();
    if (g_stallReady.load(std::memory_order_acquire))
        ObserveStallRadialStep(reinterpret_cast<uintptr_t>(state),delta);
    SetLastError(error);
    native(state,delta);
}

__declspec(noinline) __declspec(guard(nocf))
void ReleaseStalledTether(uintptr_t component,float delta) {
    // Called from the verified catch update after the native body returns.
    // Native release manages attachment, rope and events on its own.
    if (!(delta>0 && delta<=0.1f) || !g_stallReady.load(std::memory_order_acquire) ||
        !ControlledCatch(component)) return;
    uintptr_t actor=0;
    uint8_t phase=0,kind=0;
    uint32_t waypoints=0;
    if (!Get(component+8,actor) || !actor || actor!=g_obstacleOwner.load(std::memory_order_acquire) ||
        !ActiveTraversalTether(component,phase,kind,waypoints) || !waypoints ||
        !TryAcquireSRWLockExclusive(&g_stallLock)) return;
    const auto tick=StalledTetherTick();
    float elapsed=0;
    if (g_stall.pending && !g_stall.issued &&
        g_stall.component==component && g_stall.actor==actor && g_stall.kind==kind &&
        tick>=g_stall.motion.latestTick &&
        tick-g_stall.motion.latestTick<=axiom::stall::kMaxSampleGapMs) {
        elapsed=g_stall.motion.elapsed;
        g_stall.issued=true;
        g_stall.pending=false;
    }
    ReleaseSRWLockExclusive(&g_stallLock);
    if (elapsed<=0) return;
    auto native=reinterpret_cast<NativeTetherRelease>(TargetAddress(Role::TetherRelease));
    native(reinterpret_cast<void*>(component),0,2,0,true);
    uint8_t after=255;
    Get(component+CatchMembers().phase,after);
    AcquireSRWLockExclusive(&g_stallLock);
    g_tetherReleaseEvent={tick,elapsed,phase,after};
    ReleaseSRWLockExclusive(&g_stallLock);
}

void DrainStalledTether() {
    TetherReleaseEvent event{};
    AcquireSRWLockExclusive(&g_stallLock);
    event=g_tetherReleaseEvent;
    g_tetherReleaseEvent={};
    ReleaseSRWLockExclusive(&g_stallLock);
    if (!event.tick) return;
    char message[200]{};
    snprintf(message,sizeof(message),
        "AxiomObstacle tick=%llu event=stalled-tether-release-requested seconds=%.3f phaseBefore=%u phaseAfter=%u",
        static_cast<unsigned long long>(event.tick),event.stalledSeconds,unsigned(event.before),unsigned(event.after));
    Log(message);
}
