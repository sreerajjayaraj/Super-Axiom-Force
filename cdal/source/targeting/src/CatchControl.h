// Included after the game's guarded memory reader.

struct CatchControl {
    uintptr_t actor=0;
    uintptr_t context=0;
    uintptr_t token=0;
};

bool SameControl(const CatchControl& a,const CatchControl& b) {
    return a.actor==b.actor && a.context==b.context && a.token==b.token;
}

CatchControl ReadCatchControl(uintptr_t actor) {
    // Native CatchUpdate compares the current context's
    // control token to the actor's token and requires the actor's local flag.
    // The context's +50 actor pointer is a different field.
    uintptr_t root=0,context=0,token=0,actorToken=0,again=0;
    uint8_t local=0;
    const auto& layout=CatchMembers();
    if (!actor || !Get(TargetAddress(Role::ClientRootSlot),root) || !root ||
        !Get(root+layout.controlContext,context) || !context ||
        !Get(context+layout.contextToken,token) || !token ||
        !Get(actor+layout.actorToken,actorToken) || token!=actorToken ||
        !Get(actor+layout.localFlag,local) || !local ||
        !Get(context+layout.contextToken,again) || again!=token) return {};
    return {actor,context,token};
}
