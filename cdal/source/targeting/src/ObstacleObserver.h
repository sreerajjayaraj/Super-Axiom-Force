// Included inside the bridge namespace after its trace event lock.
std::atomic<bool> g_straightPullOwned{false};
bool g_obstaclePathReady=false;
std::atomic<uintptr_t> g_obstacleOwner{0};
std::atomic<uint32_t> g_obstacleGateEntries{0};
std::atomic<uint32_t> g_obstacleWaypointReads{0};
static_assert(std::atomic<uintptr_t>::is_always_lock_free &&
              sizeof(g_obstacleOwner)==sizeof(uintptr_t));
static_assert(std::atomic<uint32_t>::is_always_lock_free &&
              sizeof(g_obstacleGateEntries)==sizeof(uint32_t));
struct ObstacleSample {
    uint64_t tick=0;
    axiom::surface::Point direction{};
    float solverDistance=0.f;
    bool playerOwner=false;
};
ObstacleSample g_obstacleEvent{};
std::atomic<uint64_t> g_nextObstacle{0};

enum class ObstaclePathStage { Correction, Basis, Length, Display };

using NativeObstacleQuaternion=void(*)(void*,const void*,const void*);

__declspec(noinline) __declspec(guard(nocf))
void TraceObstacleCorrection(void* quaternion,const void* from,const void* to) {
    auto call=reinterpret_cast<NativeObstacleQuaternion>(TargetAddress(Role::WaypointQuaternion));
    call(quaternion,from,to);
    if (!g_straightPullOwned.load(std::memory_order_relaxed) ||
        g_stopping.load(std::memory_order_relaxed)) return;
    const auto savedError=GetLastError();
    const auto tick=GetTickCount64();
    if (tick>=g_nextObstacle.load(std::memory_order_relaxed)) {
        const auto state=reinterpret_cast<uintptr_t>(quaternion)-0x80;
        uintptr_t owner=0;
        ObstacleSample event{};
        event.tick=tick;
        event.playerOwner=Get(state+0x20,owner) &&
            owner==g_obstacleOwner.load(std::memory_order_acquire) && ReadCatchControl(owner).actor;
        if (Get(reinterpret_cast<uintptr_t>(to),event.direction) &&
            std::isfinite(axiom::surface::Length(event.direction)) &&
            Get(state+0xB4,event.solverDistance) && std::isfinite(event.solverDistance) &&
            TryAcquireSRWLockExclusive(&g_traceLock)) {
            if (!g_obstacleEvent.tick || (event.playerOwner && !g_obstacleEvent.playerOwner))
                g_obstacleEvent=event;
            g_nextObstacle.store(tick+125,std::memory_order_relaxed);
            ReleaseSRWLockExclusive(&g_traceLock);
        }
    }
    SetLastError(savedError);
}

void LogObstacleCorrection(const ObstacleSample& obstacle) {
    if (!obstacle.tick) return;
    char text[256]{};
    snprintf(text,sizeof(text),
             "AxiomObstacle tick=%llu event=native-correction owner=%s solverDistance=%.3f direction=[%.4f,%.4f,%.4f]",
             static_cast<unsigned long long>(obstacle.tick),obstacle.playerOwner?"player":"unverified",
             obstacle.solverDistance,obstacle.direction[0],obstacle.direction[1],obstacle.direction[2]);
    Log(text);
}
