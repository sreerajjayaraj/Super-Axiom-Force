#pragma once

// Included in the bridge's private namespace after the host and log helpers.

using axiom::trace::Path;
using axiom::trace::Sample;
using axiom::trace::Result;
using axiom::trace::ResetReason;

constexpr std::array<const char*,3> kPathNames{"none","ray","sweep"};
constexpr std::array<const char*,6> kOutcomeNames{
    "no-query","no-physics-hit","post-query-rejected","raw-hit","attachable","state-unavailable"};
constexpr size_t kResetSlot=kPathNames.size()*kOutcomeNames.size();
constexpr std::array<const char*,3> kResetReasons{"unknown","actor-mode","context-override"};
constexpr size_t kClearSlot=kResetSlot+kResetReasons.size();
constexpr size_t kExternalResetSlot=kClearSlot+kPathNames.size()*kResetReasons.size();
constexpr size_t kTraceStride=kExternalResetSlot+1;
constexpr unsigned kTraceRowsPerOutcome=120;

size_t TraceIndex(Path path,Result result,bool unlimited) {
    return (unlimited?kTraceStride:0)+static_cast<size_t>(path)*kOutcomeNames.size()+
           static_cast<size_t>(result);
}
size_t TraceResetIndex(bool unlimited,ResetReason reason) {
    return (unlimited?kTraceStride:0)+kResetSlot+static_cast<size_t>(reason);
}

size_t TraceClearIndex(bool unlimited,Path path,ResetReason reason=ResetReason::Unknown) {
    return (unlimited?kTraceStride:0)+kClearSlot+
           static_cast<size_t>(path)*kResetReasons.size()+static_cast<size_t>(reason);
}

size_t TraceExternalResetIndex(bool unlimited) {
    return (unlimited?kTraceStride:0)+kExternalResetSlot;
}

struct TraceSlot {
    Sample sample{};
    bool pending=false;
};
struct NativeRayVector;
struct TargetFrame {
    void* component=nullptr;
    Sample sample{};
    uint32_t expectedConversions=0;
    NativeRayVector* retryVector=nullptr;
    std::array<uint32_t,axiom::trace::kRayCandidateLimit> retryKinds{};
    bool contiguousConversions=true;
    uintptr_t firstCandidate=0;
    void* world=nullptr;
    std::array<uint8_t,0x48> searchQuery{};
    unsigned surfaceProbe=axiom::surface::kNoProbe;
    float effectiveRange=0.f;
    bool unlimited=false;
    axiom::surface::Point offeredPoint{},redPoint{};
};
DWORD g_traceTls=TLS_OUT_OF_INDEXES;
std::array<std::atomic<uint64_t>,2*kTraceStride> g_traceNext{};
std::array<unsigned,2*kTraceStride> g_traceRows{};
std::array<TraceSlot,2*kTraceStride> g_traceSlots{};
SRWLOCK g_traceLock=SRWLOCK_INIT;
std::atomic<bool> g_traceUnlimited{false};

const axiom::native::CatchLayout& CatchMembers() {
    return g_nativeRoles.Layout();
}

#include "CatchControl.h"
#include "ObstacleObserver.h"

using NativeUpdate=void(*)(void*,float);
using NativeTarget=void(*)(void*,const void*);
using NativeDispatch=void(*)(void*,const void*,void*,void*);
using NativeCandidateConvert=void(*)(void*,const void*,void*,uint8_t);
using NativeSweep=bool(*)(void*,const void*,uint8_t,void*,float);
using NativeReset=void(*)(void*);

CatchControl ReadControlledCatch(uintptr_t component) {
    std::array<uintptr_t,2> object{};
    if (!Get(component,object) || object[0]!=TargetAddress(Role::CatchComponentVTable)) return {};
    return ReadCatchControl(object[1]);
}

bool ControlledCatch(uintptr_t component) {
    return ReadControlledCatch(component).actor!=0;
}

uint8_t ReadActorMode(uintptr_t component) {
    uintptr_t actor=0, parts=0, action=0, root=0, state=0;
    uint8_t mode=255;
    const bool found=Get(component+8,actor) && actor &&
        Get(actor+0x68,parts) && parts &&
        Get(parts+0x40,action) && action &&
        Get(action+0x88,root) && root &&
        Get(root+0x10,state) && state && Get(state+0xFA,mode);
    return found?mode:255;
}

#include "StalledTetherRuntime.h"

void QueueTraceRow(size_t index,const Sample& sample,uint64_t interval,bool capped) {
    auto& next=g_traceNext[index];
    if (sample.tick<next.load(std::memory_order_relaxed) ||
        !TryAcquireSRWLockExclusive(&g_traceLock)) return;
    if (!g_traceSlots[index].pending && sample.tick>=next.load(std::memory_order_relaxed)) {
        g_traceSlots[index]={sample,true};
        const bool reachedCap=capped && ++g_traceRows[index]>=kTraceRowsPerOutcome;
        next.store(reachedCap?UINT64_MAX:sample.tick+interval,std::memory_order_relaxed);
    }
    ReleaseSRWLockExclusive(&g_traceLock);
}

void QueueTargetTrace(const Sample& sample,bool unlimited) {
    const Result outcome=axiom::trace::Outcome(sample);
    const bool heartbeat=sample.path==Path::None && outcome==Result::NoQuery;
    QueueTraceRow(TraceIndex(sample.path,outcome,unlimited),sample,heartbeat?8000:800,!heartbeat);
    if (sample.reset) QueueTraceRow(TraceResetIndex(unlimited,sample.resetReason),sample,800,false);
    if (axiom::trace::CursorCleared(sample))
        QueueTraceRow(TraceClearIndex(unlimited,sample.path,sample.resetReason),sample,250,false);
}

void LogTargetTrace(const Sample& sample,size_t index) {
    const size_t slot=index%kTraceStride;
    const char* event=slot==kExternalResetSlot?"external-reset":
                      slot>=kClearSlot?"cursor-cleared":slot>=kResetSlot?"pre-query-reset":"update";
    const char* reason=sample.reset?kResetReasons[static_cast<size_t>(sample.resetReason)]:"none";
    const char* outcome=kOutcomeNames[static_cast<size_t>(axiom::trace::Outcome(sample))];
    const auto hit=axiom::trace::PublishedHit(sample);
    const char* provenance=hit.source==axiom::trace::RaySource::WithBody?"body":
                           hit.source==axiom::trace::RaySource::WithoutBody?"no-body":"unknown";
    char text[800]{};
    snprintf(text,sizeof(text),
        "TargetTrace6 tick=%llu unlimited=%u event=%s path=%s outcome=%s queried=%u ray=%.3f "
        "hits=%u shape=%u before=%u/%u after=%u/%u preReset=%u resetReason=%s "
        "sampledActorMode=%u "
        "start=[%.4f,%.4f,%.4f] end=[%.4f,%.4f,%.4f] hit=[%.4f,%.4f,%.4f] converted=%u rawSource=%s kind=%u material=%u probe=%u offered=%u recovery=%s redRayDistance=%.3f offeredRayDistance=%.3f gridPrefix=%u retryHits=%u retryGridPrefix=%u retryHeadBody=%u retryHeadMaterial=%u",
        static_cast<unsigned long long>(sample.tick),unsigned(index>=kTraceStride),event,
        kPathNames[static_cast<size_t>(sample.path)],outcome,unsigned(sample.queried),
        sample.rayLength,sample.count,unsigned(sample.queryKind),
        unsigned(sample.beforeMode),unsigned(sample.beforeRaw),unsigned(sample.mode),unsigned(sample.raw),
        unsigned(sample.reset),reason,unsigned(sample.sampledActorMode),sample.from[0],sample.from[1],sample.from[2],sample.to[0],
        sample.to[1],sample.to[2],sample.hit[0],sample.hit[1],sample.hit[2],
        sample.converted,provenance,hit.kind,hit.material,unsigned(sample.probeTried),unsigned(sample.probeOffered),
        axiom::surface::RecoveryName(sample.recovery),sample.redRayDistance,sample.offeredRayDistance,
        sample.gridPrefix,sample.retryHits,sample.retryGridPrefix,unsigned(sample.retryHeadBody),sample.retryHeadMaterial);
    Log(text);
}

#include "NearbySurfaceRuntime.h"

CatchControl g_targetControl{};
bool g_controlChanged=false;
uint32_t g_controlUid=0;

void ReplaceTargetControlLocked(const CatchControl& control) {
    if (SameControl(g_targetControl,control)) return;
    g_obstacleOwner.store(0,std::memory_order_release);
    ClearStalledTether();
    g_lastRed={};
    g_publishedRecovery={};
    g_dispatchedTethers={};
    g_dispatchedIndex=0;
    g_targetControl=control;
    g_controlUid=0;
    if (control.actor) Get(control.actor+0x60,g_controlUid);
    g_controlChanged=true;
}

CatchControl UpdateTargetControl(uintptr_t component) {
    if (g_stopping.load(std::memory_order_acquire)) return {};
    AcquireSRWLockExclusive(&g_traceLock);
    const auto control=g_stopping.load(std::memory_order_acquire)?
        CatchControl{}:ReadControlledCatch(component);
    if (control.actor) {
        ReplaceTargetControlLocked(control);
        if (g_straightPullOwned.load(std::memory_order_relaxed))
            g_obstacleOwner.store(control.actor,std::memory_order_release);
    }
    ReleaseSRWLockExclusive(&g_traceLock);
    return control;
}

void RefreshTargetControl(bool obstaclePath) {
    AcquireSRWLockExclusive(&g_traceLock);
    if (g_targetControl.actor && (g_stopping.load(std::memory_order_acquire) ||
        !SameControl(g_targetControl,ReadCatchControl(g_targetControl.actor))))
        ReplaceTargetControlLocked({});
    if (!obstaclePath) g_obstacleOwner.store(0,std::memory_order_release);
    ReleaseSRWLockExclusive(&g_traceLock);
}

void DrainTargetTrace() {
    DrainStalledTether();
    std::array<TraceSlot,2*kTraceStride> slots{};
    decltype(g_attachmentEvents) attachments{};
    decltype(g_castEvents) casts{};
    size_t count=0,castCount=0;
    ObstacleSample obstacle{};
    unsigned dropped=0;
    bool controlChanged=false;
    uint32_t controlUid=0;
    AcquireSRWLockExclusive(&g_traceLock);
    controlChanged=g_controlChanged;
    controlUid=g_controlUid;
    g_controlChanged=false;
    slots=g_traceSlots;
    count=g_attachmentCount;
    attachments=g_attachmentEvents;
    casts=g_castEvents;
    castCount=g_castCount;
    obstacle=g_obstacleEvent;
    g_obstacleEvent={};
    g_castCount=0;
    dropped=g_attachmentDropped;
    g_attachmentCount=0;
    g_attachmentDropped=0;
    for (auto& slot:g_traceSlots) slot.pending=false;
    ReleaseSRWLockExclusive(&g_traceLock);
    if (controlChanged) {
        char message[100]{};
        snprintf(message,sizeof(message),"AxiomControl event=active-catch-changed uid=%08X",controlUid);
        Log(message);
    }
    LogObstacleCorrection(obstacle);
    const auto reads=g_obstacleWaypointReads.exchange(0,std::memory_order_relaxed);
    if (reads) {
        char message[128]{};
        snprintf(message,sizeof(message),"AxiomObstacle event=waypoint-basis-used count=%u",reads);
        Log(message);
    }
    const auto entries=g_obstacleGateEntries.exchange(0,std::memory_order_relaxed);
    if (entries) {
        char message[120]{};
        snprintf(message,sizeof(message),"AxiomObstacle event=controlled-solver-entry count=%u",entries);
        Log(message);
    }
    for (size_t i=0;i<slots.size();++i)
        if (slots[i].pending) LogTargetTrace(slots[i].sample,i);
    for (size_t i=0;i<castCount;++i) {
        const auto& cast=casts[i];
        char text[290]{};
        snprintf(text,sizeof(text),"AxiomCast tick=%llu event=recovered-target-dispatched recoveredTick=%llu "
                 "rayDistance=%.3f effectiveRange=%.3f unlimited=%u anchor=[%.4f,%.4f,%.4f] recovery=%s redRayDistance=%.3f",
                 static_cast<unsigned long long>(cast.castTick),static_cast<unsigned long long>(cast.tick),
                 cast.distance,cast.range,unsigned(cast.unlimited),cast.point[0],cast.point[1],cast.point[2],
                 axiom::surface::RecoveryName(cast.recovery),cast.redRayDistance);
        Log(text);
    }
    for (size_t i=0;i<count;++i) {
        const auto& a=attachments[i];
        char text[345]{};
        snprintf(text,sizeof(text),"AxiomAttachment tick=%llu event=surface-attached lane=%u kind=%u distance=%.3f unlimited=%u anchorKnown=%u anchor=[%.4f,%.4f,%.4f] recoveredAnchorTick=%llu recoveredCastTick=%llu recoveredRayDistance=%.3f effectiveRange=%.3f recovery=%s redRayDistance=%.3f",
                 static_cast<unsigned long long>(a.tick),unsigned(a.lane),unsigned(a.kind),
                 a.distance,unsigned(a.unlimited),unsigned(a.anchorKnown),a.anchor[0],a.anchor[1],a.anchor[2],
                 static_cast<unsigned long long>(a.recoveredTick),static_cast<unsigned long long>(a.castTick),
                 a.recoveredDistance,a.effectiveRange,axiom::surface::RecoveryName(a.recovery),a.redRayDistance);
        Log(text);
    }
    if (dropped) {
        char text[100]{};
        snprintf(text,sizeof(text),"AxiomAttachment dropped=%u",dropped);
        Log(text);
    }
}

bool ReadCursor(uintptr_t component,uint8_t& mode,bool& raw,float (*hit)[3]=nullptr) {
    std::array<uint8_t,20> state{};
    if (!Get(component+0x140,state) || state[0]>2 || state[4]>1) return false;
    mode=state[0];
    raw=state[4]==1;
    if (raw && hit) std::memcpy(*hit,state.data()+8,sizeof(*hit));
    return true;
}

// Wrap the native outer update without altering its body or its callers' ABI.
__declspec(noinline) __declspec(guard(nocf))
void TraceUpdate(void* object,float delta) {
    auto native=reinterpret_cast<NativeUpdate>(TargetAddress(Role::CatchUpdate));
    const auto component=reinterpret_cast<uintptr_t>(object);
    const DWORD beforeError=GetLastError();
    CatchControl control{};
    if (g_initialized.load(std::memory_order_acquire) && !g_stopping.load(std::memory_order_acquire) &&
        !TlsGetValue(g_traceTls)) control=UpdateTargetControl(component);
    if (!control.actor) {
        SetLastError(beforeError);
        native(object,delta);
        return;
    }
    TargetFrame frame{};
    frame.component=object;
    frame.sample.tick=GetTickCount64();
    const bool unlimited=g_traceUnlimited.load(std::memory_order_relaxed);
    ReadCursor(component,frame.sample.beforeMode,frame.sample.beforeRaw);
    if (!TlsSetValue(g_traceTls,&frame)) {
        SetLastError(beforeError);
        native(object,delta);
        return;
    }
    SetLastError(beforeError);
    DWORD nativeError=0;
    __try {
        native(object,delta);
    } __finally {
        nativeError=GetLastError();
        TlsSetValue(g_traceTls,nullptr);
        SetLastError(nativeError);
    }
    if (!SameControl(control,ReadControlledCatch(component))) {
        SetLastError(nativeError);
        return;
    }
    ReadCursor(component,frame.sample.mode,frame.sample.raw,&frame.sample.hit);
    const bool accepted=frame.sample.probeOffered && frame.sample.mode==0 && frame.sample.raw &&
        std::memcmp(frame.sample.hit,frame.offeredPoint.data(),sizeof(frame.sample.hit))==0;
    RecordSurfaceResult(frame,accepted);
    if (accepted) RememberRecovery(frame,unlimited);
    RememberRedHit(frame,unlimited);
    if (!accepted && (frame.sample.queried || frame.sample.mode!=0)) ClearPublishedRecovery(object);
    QueueTargetTrace(frame.sample,unlimited);
    ReleaseStalledTether(component,delta);
    SetLastError(nativeError);
}

__declspec(noinline) __declspec(guard(nocf))
void TraceTarget(void* object,const void* aim) {
    auto native=reinterpret_cast<NativeTarget>(TargetAddress(Role::Primary));
    const DWORD beforeError=GetLastError();
    auto* frame=static_cast<TargetFrame*>(TlsGetValue(g_traceTls));
    if (frame && frame->component==object) frame->sample.path=Path::Primary;
    SetLastError(beforeError);
    native(object,aim);
}

__declspec(noinline) __declspec(guard(nocf))
void TraceDispatch(void* world,const void* query,void* collector,void* context) {
    auto native=reinterpret_cast<NativeDispatch>(TargetAddress(Role::Ray));
    const DWORD beforeError=GetLastError();
    auto* frame=static_cast<TargetFrame*>(TlsGetValue(g_traceTls));
    SetLastError(beforeError);
    native(world,query,collector,context);
    if (!frame || frame->sample.path!=Path::Primary || frame->sample.queried) return;
    const DWORD nativeError=GetLastError();
    const auto input=reinterpret_cast<uintptr_t>(query);
    uint32_t filter=0,count=0;
    float points[2][3]{};
    if (Get(input+8,filter) && filter==g_nativeRoles.QueryFilter() && Get(input+0x28,points) &&
        Get(reinterpret_cast<uintptr_t>(collector)+0xC,count) &&
        axiom::trace::RecordQuery(frame->sample,filter,points[0],points[1],count,g_nativeRoles.QueryFilter())) {
        // Native primary query has no context pointer with external lifetime.
        // Refuse retry if its optional context/filter pointers are populated.
        if (count && count<=frame->sample.candidates.size() && g_searchReady.load(std::memory_order_acquire) &&
            Get(input,frame->searchQuery) &&
            std::all_of(frame->searchQuery.begin()+0x18,frame->searchQuery.begin()+0x28,
                        [](uint8_t byte){return byte==0;})) {
            frame->world=world;
            frame->expectedConversions=count;
            frame->effectiveRange=CurrentEffectiveRange();
            frame->unlimited=g_traceUnlimited.load(std::memory_order_relaxed);
        }
        const bool unlimited=g_traceUnlimited.load(std::memory_order_relaxed);
        const auto tick=frame->sample.tick;
        for (auto outcome : {Result::Raw,Result::Accepted}) {
            const auto slot=TraceIndex(Path::Primary,outcome,unlimited);
            if (tick>=g_traceNext[slot].load(std::memory_order_relaxed)) {
                frame->expectedConversions=count;
                break;
            }
        }
    }
    SetLastError(nativeError);
}

// The geometry is live only during the native conversion. Snapshot its
// plain values here, using the same call and never retaining a body pointer.
__declspec(noinline) __declspec(guard(nocf))
void TraceCandidateConvert(void* context,const void* hit,void* candidate,uint8_t absolute) {
    auto native=reinterpret_cast<NativeCandidateConvert>(TargetAddress(Role::CandidateConvert));
    const DWORD beforeError=GetLastError();
    auto* frame=static_cast<TargetFrame*>(TlsGetValue(g_traceTls));
    SetLastError(beforeError);
    native(context,hit,candidate,absolute);
    if (!frame) return;
    if (frame->retryVector) {
        const DWORD nativeError=GetLastError();
        const auto base=reinterpret_cast<uintptr_t>(frame->retryVector->entries);
        const auto output=reinterpret_cast<uintptr_t>(candidate);
        if (absolute==1 && base && output>=base) {
            const auto offset=output-base;
            const auto slot=offset/sizeof(NativeRayCandidate);
            if (slot<frame->retryKinds.size() && slot<frame->retryVector->capacity &&
                offset%sizeof(NativeRayCandidate)==0)
                Get(reinterpret_cast<uintptr_t>(hit)+0x88,frame->retryKinds[slot]);
        }
        SetLastError(nativeError);
        return;
    }
    if (!frame->expectedConversions) return;
    --frame->expectedConversions;
    auto& sample=frame->sample;
    if (sample.count>sample.candidates.size() || sample.converted>=sample.count || absolute!=1)
        return;
    const DWORD nativeError=GetLastError();
    const auto from=reinterpret_cast<uintptr_t>(hit);
    const auto to=reinterpret_cast<uintptr_t>(candidate);
    auto& record=sample.candidates[sample.converted];
    std::array<uint8_t,0x58> bytes{};
    if (Get(to,bytes) && Get(from+0x88,record.kind)) {
        uintptr_t body=0;
        std::memcpy(record.point,bytes.data()+8,sizeof(record.point));
        std::memcpy(&record.material,bytes.data()+0x48,sizeof(record.material));
        std::memcpy(&body,bytes.data()+0x50,sizeof(body));
        record.body=body!=0;
        if (!sample.converted) frame->firstCandidate=to;
        if (to!=frame->firstCandidate+sample.converted*bytes.size()) frame->contiguousConversions=false;
        ++sample.converted;
        if (!frame->expectedConversions && sample.converted==sample.count && frame->contiguousConversions) {
            SetLastError(nativeError);
            ProbeNearbySurface(*frame,reinterpret_cast<NativeRayCandidate*>(frame->firstCandidate));
        }
    }
    SetLastError(nativeError);
}

// This native query sweeps a shape. Its two placement vectors can coincide.
__declspec(noinline) __declspec(guard(nocf))
bool TraceSweep(void* world,const void* query,uint8_t kind,void* result,float epsilon) {
    auto native=reinterpret_cast<NativeSweep>(TargetAddress(Role::Sweep));
    const DWORD beforeError=GetLastError();
    auto* frame=static_cast<TargetFrame*>(TlsGetValue(g_traceTls));
    if (!frame) {
        SetLastError(beforeError);
        return native(world,query,kind,result,epsilon);
    }
    frame->sample.path=Path::Alternate;
    SetLastError(beforeError);
    const bool hit=native(world,query,kind,result,epsilon);
    const DWORD nativeError=GetLastError();
    const auto input=reinterpret_cast<uintptr_t>(query);
    std::array<uintptr_t,2> vectors{};
    uint32_t count=0, filter=0;
    uint16_t shape=0;
    float points[2][3]{};
    if (Get(input+8,filter) && filter==g_nativeRoles.QueryFilter() && Get(input+0x28,shape) && Get(input+0x48,points) &&
        (!hit || (Get(reinterpret_cast<uintptr_t>(result),vectors) &&
                  (vectors[0] || vectors[1]) && Get((vectors[0]?vectors[0]:vectors[1])+8,count) && count)))
        axiom::trace::RecordSweep(frame->sample,count,shape,points[0],points[1]);
    SetLastError(nativeError);
    return hit;
}

__declspec(noinline) __declspec(guard(nocf))
void TracePreQueryReset(void* object,uint8_t resetFlag) {
    auto native=reinterpret_cast<NativeReset>(TargetAddress(Role::ResetCatchState));
    const DWORD beforeError=GetLastError();
    auto* frame=static_cast<TargetFrame*>(TlsGetValue(g_traceTls));
    if (frame && frame->component==object) {
        frame->sample.reset=true;
        frame->sample.resetReason=axiom::trace::DecodeResetReason(resetFlag);
        const bool unlimited=g_traceUnlimited.load(std::memory_order_relaxed);
        const auto index=TraceResetIndex(unlimited,frame->sample.resetReason);
        if (frame->sample.beforeRaw || frame->sample.beforeMode<2 ||
            frame->sample.tick>=g_traceNext[index].load(std::memory_order_relaxed))
            frame->sample.sampledActorMode=ReadActorMode(reinterpret_cast<uintptr_t>(object));
    }
    SetLastError(beforeError);
    native(object);
}

// The action-state callback can reset the same target outside its frame update.
__declspec(noinline) __declspec(guard(nocf))
void TraceExternalReset(void* object) {
    auto native=reinterpret_cast<NativeReset>(TargetAddress(Role::ResetCatchState));
    const auto component=reinterpret_cast<uintptr_t>(object);
    const DWORD beforeError=GetLastError();
    Sample sample{};
    const bool tracked=g_initialized.load(std::memory_order_acquire) &&
                       !g_stopping.load(std::memory_order_acquire) && ControlledCatch(component) &&
                       ReadCursor(component,sample.beforeMode,sample.beforeRaw);
    SetLastError(beforeError);
    native(object);
    if (!tracked) return;
    const DWORD nativeError=GetLastError();
    sample.tick=GetTickCount64();
    if (ControlledCatch(component) && ReadCursor(component,sample.mode,sample.raw) &&
        axiom::trace::CursorCleared(sample)) {
        const bool unlimited=g_traceUnlimited.load(std::memory_order_relaxed);
        QueueTraceRow(TraceExternalResetIndex(unlimited),sample,250,false);
    }
    SetLastError(nativeError);
}


quiesced_patch::Check TraceWitness(Role role) {
    const auto capture=g_nativeRoles.Witness(role);
    return {reinterpret_cast<const uint8_t*>(TargetAddress(role)),capture.data(),capture.size()};
}

enum class TraceInstall { Installed, Retry, Refused };

TraceInstall TraceRefusal(const char* stage,uintptr_t rva=0,DWORD detail=0) {
    char message[200]{};
    snprintf(message,sizeof(message),"Surface trace install: stage=%s rva=0x%llX detail=0x%lX.",
             stage,static_cast<unsigned long long>(rva),detail);
    Log(message);
    return TraceInstall::Refused;
}


#include "TargetTraceHooks.h"
