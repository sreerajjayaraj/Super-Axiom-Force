#include "SuperAxiomForce/SuperAxiomForce.cpp"
#include "../source/targeting/src/TargetingRoles.h"

// Negative checks run in their own mapping. A SEC_IMAGE write can turn
// WRITECOPY into private READWRITE, so explicitly restore read-only access
// before asking the normal native owner checks to read the private page.
template<class Check>
bool RefusesChangedByte(const uint8_t* location, DWORD protection, Check check) {
    auto* byte = const_cast<uint8_t*>(location);
    DWORD originalProtection = 0;
    if (!VirtualProtect(byte, 1, protection, &originalProtection)) return false;
    volatile uint8_t& observed = *byte;
    const uint8_t original = observed;
    observed = static_cast<uint8_t>(original ^ 1u);
    const DWORD inspection = originalProtection == PAGE_EXECUTE_WRITECOPY ? PAGE_EXECUTE_READ :
                             originalProtection == PAGE_WRITECOPY ? PAGE_READONLY : originalProtection;
    DWORD ignored = 0;
    if (!VirtualProtect(byte, 1, inspection, &ignored)) return false;
    const bool executable = protection == PAGE_EXECUTE_WRITECOPY;
    const bool refused = (!executable || FlushInstructionCache(GetCurrentProcess(), byte, 1)) && check();
    if (!VirtualProtect(byte, 1, protection, &ignored)) return false;
    observed = original;
    return VirtualProtect(byte, 1, inspection, &ignored) &&
           (!executable || FlushInstructionCache(GetCurrentProcess(), byte, 1)) && observed == original && refused;
}

// Only the mapped fixture writes these synthetic RIP displacements.
bool WriteMappedDisplacement(uint8_t* field, int32_t displacement) {
    DWORD protection = 0;
    if (!VirtualProtect(field, sizeof(displacement), PAGE_EXECUTE_WRITECOPY, &protection)) return false;
    std::memcpy(field, &displacement, sizeof(displacement));
    DWORD ignored = 0;
    return VirtualProtect(field, sizeof(displacement), protection, &ignored) &&
           FlushInstructionCache(GetCurrentProcess(), field, sizeof(displacement));
}

// Both audited layouts end at the public VMOVSS store. The split limit
// argument contributes seven extra bytes before the common object LEA.
size_t ConstructorWriter(const saf_adaptive::Witness& witness) {
    constexpr uint8_t store[]{0xC5, 0xFA, 0x11, 0x05};
    const auto size = witness.bytes.size();
    if ((size != 55 && size != 62) || std::memcmp(witness.bytes.data() + size - 8, store, sizeof(store)))
        return 0;
    return witness.rva + size - 8;
}

bool CheckAngularPolicy(size_t returnRva, bool suppress) {
    // Eight saved registers and 0x188 local bytes in the audited native frame.
    std::array<uintptr_t, 0x1D0 / sizeof(uintptr_t)> frame{};
    frame.back() = g_gameBase + returnRva;
    saf_hooks::Context context{};
    context.rsp = reinterpret_cast<uintptr_t>(frame.data());
    for (auto* reg : {&context.xmm1, &context.xmm2, &context.xmm3})
        std::fill(std::begin(reg->u32), std::end(reg->u32), 0x3F800000U);
    auto expected = context;
    if (suppress) expected.xmm1.u32[0] = expected.xmm2.u32[0] = expected.xmm3.u32[0] = 0;
    if (!g_coreSites[0].callback) return false;
    g_coreSites[0].callback(context);
    return !std::memcmp(&context, &expected, sizeof(context));
}

bool CheckScalarDisplacement(const saf_core::Plan& stock, int32_t delta, bool pullOnly,
                             const char* expectedRefusal) {
    struct Operand { size_t field; int32_t original; };
    std::vector<Operand> operands;
    const auto& binding = stock.bindings;
    const auto add = [&](size_t field) {
        int32_t value = 0;
        std::memcpy(&value, g_image.bytes + field, sizeof(value));
        operands.push_back({field, value});
    };
    if (!pullOnly) {
        for (const auto& operand : binding.scopedRange) add(operand.offset);
    }
    add(binding.scopedPull.offset);
    size_t writers = 0;
    for (const auto& witness : stock.witnesses) {
        const auto writer = ConstructorWriter(witness);
        if (!writer) continue;
        const auto field = writer + 4;
        const auto target = saf_adaptive::DecodeRelative(field, g_image.bytes + field);
        if (target == binding.pull.target ||
            (!pullOnly && (target == binding.range.target || target == binding.limit.target))) {
            add(field);
            ++writers;
        }
    }
    if (writers != (pullOnly ? 1U : 3U)) return false;

    size_t attempted = 0;
    bool written = true;
    for (const auto& operand : operands) {
        ++attempted;
        if (!WriteMappedDisplacement(const_cast<uint8_t*>(g_image.bytes + operand.field), operand.original + delta)) {
            written = false;
            break;
        }
    }
    const auto result = written ? ResolveCorePlan() : saf_core::Plan{};
    bool restored = true;
    for (const auto& operand : std::span(operands).first(attempted)) {
        restored = WriteMappedDisplacement(const_cast<uint8_t*>(g_image.bytes + operand.field), operand.original) && restored;
    }
    if (!written || !restored || ResolveCorePlan().refusal) return false;
    if (expectedRefusal) return result.refusal && std::string_view(result.refusal) == expectedRefusal;
    const auto& actual = result.bindings;
    return !result.refusal && actual.range.target == binding.range.target + delta &&
           actual.limit.target == binding.limit.target + delta && actual.pull.target == binding.pull.target + delta;
}

int wmain(int argc, wchar_t** argv) {
    if (argc != 3 && argc != 4) return 2;
    const auto mode = argc == 4 ? std::wstring_view(argv[3]) : std::wstring_view{};
    const bool nativeRefusal = mode == L"--native-refusal";
    const bool dataRefusal = mode == L"--targeting-data-refusal";
    if (argc == 4 && !nativeRefusal && !dataRefusal) {
        if (StandaloneSafLoaded()) return 1;
        const auto legacy = LoadLibraryExW(argv[3], nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!legacy || !StandaloneSafLoaded()) {
            std::fputs("Standalone SAF load guard missed a loaded legacy ASI\n", stderr);
            return 1;
        }
        if (!FreeLibrary(legacy) || StandaloneSafLoaded()) return 1;
        std::puts("PASS startup guard detects the loaded standalone ASI and permits the CDAL-only process");
    }
    const auto config_root = std::filesystem::current_path() / "saf-identity-fixture" /
                             std::to_string(GetCurrentProcessId());
    const auto host_dir = config_root / "game";
    const auto module_dir = config_root / "plugin";
    std::filesystem::create_directories(host_dir);
    std::filesystem::create_directories(module_dir);
    const auto legacy_ini = host_dir / "SuperAxiomForce.ini";
    const auto cdal_host_ini = host_dir / "SuperAxiomForce-cdal.ini";
    const auto cdal_module_ini = module_dir / "SuperAxiomForce-cdal.ini";
    {
        std::ofstream legacy(legacy_ini, std::ios::binary | std::ios::trunc);
        legacy << "[AxiomForce]\r\nPullSpeed=17\r\n";
        std::ofstream adjacent(cdal_module_ini, std::ios::binary | std::ios::trunc);
        adjacent << "[AxiomForce]\r\nPullSpeed=23\r\n";
        if (!legacy || !adjacent) return 2;
    }
    std::filesystem::remove(cdal_host_ini);
    const auto resolve = [&] {
        return std::filesystem::path(ResolveIniPath(host_dir.string(), module_dir.string()));
    };
    if (resolve() != cdal_module_ini) {
        std::fputs("CDAL SAF selected the legacy host INI instead of its own adjacent INI\n", stderr);
        return 1;
    }
    {
        std::ofstream deployed(cdal_host_ini, std::ios::binary | std::ios::trunc);
        deployed << "[AxiomForce]\r\nPullSpeed=42\r\n";
        if (!deployed) return 2;
    }
    if (resolve() != cdal_host_ini) return 1;
    std::puts("PASS CDAL SAF resolves only its own INI, with the DMM deployment path first");

    const auto file = CreateFileW(argv[1], GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (file == INVALID_HANDLE_VALUE) return 2;
    const auto mapping = CreateFileMappingW(file, nullptr, PAGE_READONLY | SEC_IMAGE, 0, 0, nullptr);
    CloseHandle(file);
    if (!mapping) return 2;
    const auto image = static_cast<const std::uint8_t*>(MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0));
    CloseHandle(mapping);
    if (!image) return 2;
    const auto& dos = *reinterpret_cast<const IMAGE_DOS_HEADER*>(image);
    const auto& nt = *reinterpret_cast<const IMAGE_NT_HEADERS64*>(image + dos.e_lfanew);
    g_image.bytes = image;
    g_image.size = nt.OptionalHeader.SizeOfImage;
    g_gameBase = reinterpret_cast<std::uintptr_t>(image);
    g_gameSize = g_image.size;
    const auto* sections = IMAGE_FIRST_SECTION(&nt);
    for (unsigned i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        const auto& section = sections[i];
        const native::Range span{section.VirtualAddress, section.Misc.VirtualSize};
        if (!span.size || !IsReadableMemory(image + span.offset, span.size)) continue;
        if (section.Characteristics & IMAGE_SCN_MEM_READ) g_image.readable.push_back(span);
        if (section.Characteristics & IMAGE_SCN_MEM_EXECUTE) g_image.code.push_back(span);
        else if (section.Characteristics & IMAGE_SCN_MEM_WRITE) g_image.writable.push_back(span);
    }
    const auto& exception = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    g_image.exceptions = {exception.VirtualAddress, exception.Size};

    cdal::Options options;
    options.directory = argv[2];
    options.module_base = image;
    options.module_size = g_gameSize;
    std::string error;
    if (!saf_cdal::Open(error, options)) {
        std::fprintf(stderr, "CDAL initialization: %s\n", error.c_str());
        return 1;
    }
    if (dataRefusal) {
        namespace names = cdal::ids::ClientRemoteCatchActorComponent;
        cdal_adapter_info adapter{};
        adapter.struct_size = sizeof(adapter);
        if (cdal_lookup_adapter(names::UpdateStateWrapper_ParentPathArgSetup, &adapter) == CDAL_OK)
            std::printf("Exact CDAL advertises adapter %u for raw targeting input %u\n", adapter.target_id, adapter.id);
        axiom::native::Roles roles;
        if (roles.Initialize(g_gameBase, g_gameSize, nt.OptionalHeader.ImageBase) ||
            roles.QueryFilter() || roles.Address(axiom::native::Role::ParentBranch) || roles.Layout().phase) {
            std::fputs("Invalid exact targeting data exposed a live profile\n", stderr);
            return 1;
        }
        std::printf("PASS invalid exact targeting data leaves the profile inert (failed role %u)\n",
                    static_cast<unsigned>(roles.FailedRole()));
        return 0;
    }
    auto plan = ResolveCorePlan();
    if (plan.refusal) {
        std::fprintf(stderr, "native owner and instruction witnesses: %s\n", plan.refusal);
        // Report independent targeting checks even when core binding failed.
        // Keep this diagnostic local to the fixture. No targeting hooks run.
        axiom::native::Roles probe;
        const bool targeting = probe.Initialize(g_gameBase, g_gameSize, nt.OptionalHeader.ImageBase)
                            && probe.NativeIdentityCurrent();
        std::fprintf(stderr, "targeting identity %s (failed role %u, filter %#x)\n",
                     targeting ? "ready" : "refused", static_cast<unsigned>(probe.FailedRole()),
                     static_cast<unsigned>(probe.QueryFilter()));
        return 1;
    }

    const auto build = cdal::build();
    // Use the stock PE fingerprints for fixture expectations. The database
    // label is deliberately swapped in an additional exact-match run.
    const bool stock4090 = nt.FileHeader.TimeDateStamp == 0x6B2386B5 && g_gameSize == 0x13C1F000;
    const bool stock4014 = nt.FileHeader.TimeDateStamp == 0x6B1B65C1 && g_gameSize == 0x1349D000;
    const bool stock3999 = nt.FileHeader.TimeDateStamp == 0x6B196C20 && g_gameSize == 0x13BA7000;
    const bool current = stock4090 || stock4014 || stock3999;
    if (!current && (nt.FileHeader.TimeDateStamp != 0x6B0D18E9 || g_gameSize != 0x142F3000)) return 2;
    const auto* stockBuild = stock4090 ? "1.0.0.4090" : stock4014 ? "1.0.0.4014" : stock3999 ? "1.0.0.3999" : "1.0.0.3850";
    std::printf("Exact CDAL label %s, stock PE %s\n", build.c_str(), stockBuild);
    namespace component = cdal::ids::ClientRemoteCatchActorComponent;
    namespace slots = cdal::ids::pa::ClientRemoteCatchActorComponent;
    namespace frame = cdal::ids::pa::ClientFrameEventRemoteCatch;
    namespace angular = cdal::ids::AerialManeuver;
    // Audited against the instruction bytes and exception rows of each stock image.
    // A zero 4014 field indicates the same verified RVA as 3999.
    struct PublicWitness {
        uint32_t id, stock3850, stock3999, stock4014, stock4090;
    };
    const auto expectedRva = [&](const PublicWitness& site) {
        if (stock4090) return site.stock4090;
        if (stock4014 && site.stock4014) return site.stock4014;
        return current ? site.stock3999 : site.stock3850;
    };
    constexpr PublicWitness sites[]{
        {component::Ctor_VptrInit, 0x90E2560, 0x8CD0D70, 0x8CB2A10, 0x8CF0A80},
        {component::Dtor_VptrTeardown, 0x90E37E7, 0x8CD18D7, 0x8CB7757, 0x8CF67D7},
        {component::UpdateSpatialState_BodyLookupCall, 0x6AC339, 0x6C5393, 0, 0x6C55C3},
        {component::UpdateRequestMode1_BodyLookupCall, 0x6AD2D6, 0x6C6336, 0, 0x6C6566},
        {slots::Slot33_DispatcherCall, 0x6A9716, 0x6C2746, 0, 0x6C2976},
        {frame::Slot1_DispatcherCall, 0x946A42, 0x95F352, 0, 0x95FA42},
        {component::DispatchCatch_Case5Call, 0x6B199B, 0x6CA9FB, 0, 0x6CAC2B},
        {angular::AltAngularCorrection_Call, 0x144502E, 0x146AEBE, 0x146AF8E, 0x146D53E},
        {angular::AltAngularCorrection_FlagTest, 0x1444F74, 0x146AE04, 0x146AED4, 0x146D484},
    };
    for (const auto& site : sites) {
        const auto expected = expectedRva(site);
        if (cdal::address(site.id) != g_gameBase + expected) {
            std::fprintf(stderr, "Public witness %u differs from the audited %s RVA\n", site.id, stockBuild);
            return 1;
        }
    }
    std::puts("PASS all nine supplemental public IDs match their audited RVAs");
    namespace physics = cdal::ids::PhysicsQuery;
    constexpr PublicWitness targetingSites[]{
        {component::UpdateSpatialState_RayDescriptorInit, 0x6AB28B, 0x6C430A, 0, 0x6C453A},
        {component::UpdateSpatialState_RayVectorSetup, 0x6AB359, 0x6C43D8, 0, 0x6C4608},
        {component::UpdateSpatialState_RayTransferArgSetup, 0x6AB3BB, 0x6C443A, 0, 0x6C466A},
        {component::UpdateSpatialState_RayBodyBranch, 0x6AB4F1, 0x6C4571, 0, 0x6C47A1},
        {component::UpdateSpatialState_RayClassifierReturnTest, 0x6AB5BF, 0x6C463F, 0, 0x6C486F},
        {component::UpdateStateWrapper_ResetContextCall, 0x6AAAEB, 0x6C3B0C, 0, 0x6C3D3C},
        {component::UpdateStateWrapper_ParentPathArgSetup, 0x6AAD0E, 0x6C3D5B, 0, 0x6C3F8B},
        {component::UpdateStateWrapper_ModePredicateWithRequest, 0x6AA8D6, 0x6C38E8, 0, 0x6C3B18},
        {component::UpdateStateWrapper_ModePredicateNoRequest, 0x6AA989, 0x6C399B, 0, 0x6C3BCB},
        {component::DispatchCatch_CastDescriptorInit, 0x6B250C, 0x6CB56C, 0, 0x6CB79C},
        {component::ResolveBodyBackedWorldTargetOwner_BodyBlock, 0x6CD173, 0x6E6353, 0, 0x6E6583},
        {physics::HitRecordArray_Grow_CapacityCheck, 0x8BD6CA1, 0x882E159, 0x8839CF9, 0x881F049},
        {physics::HitRecordArray_Grow_PrevBufferRelease, 0x8BD6D81, 0x882E24C, 0x8839DDF, 0x881F130},
        {component::UpdateSpatialState_QueryFilterStore, 0x6AB2B7, 0x6C4336, 0, 0x6C4566},
        {component::UpdateRequestMode1_QueryFilterStore, 0x6ACD7E, 0x6C5DDE, 0, 0x6C600E},
    };
    const auto& core = plan.bindings;
    const auto rangeOperands = stock4090 ?
        std::array<std::size_t, 6>{0x6C5696, 0x6C6CAD, 0x143AEBD, 0x6C4402, 0x6C569D, 0x143AEC4} : stock4014 ?
        std::array<std::size_t, 6>{0x6C5466, 0x6C6A7D, 0x143890D, 0x6C41D2, 0x6C546D, 0x1438914} : stock3999 ?
        std::array<std::size_t, 6>{0x6C5466, 0x6C6A7D, 0x143883D, 0x6C41D2, 0x6C546D, 0x1438844} :
        std::array<std::size_t, 6>{0x6AC40C, 0x6ADA1D, 0x1413F8D, 0x6AB153, 0x6AC413, 0x1413F94};
    for (std::size_t index = 0; index < rangeOperands.size(); ++index) {
        if (core.scopedRange[index].offset != rangeOperands[index] || core.scopedRange[index].size != 4) return 1;
    }
    const auto expectedScalars = stock4090 ?
        std::array<std::size_t, 3>{0x6FCD6D8, 0x6FCD688, 0x6FCE218} : current ?
        std::array<std::size_t, 3>{0x6FC9658, 0x6FC9608, 0x6FCA198} :
        std::array<std::size_t, 3>{0x7315BF8, 0x7315BA8, 0x7316738};
    const auto expectedReturns = stock4090 ? std::array<std::size_t, 2>{0x146D463, 0x146D543} :
                                  stock4014 ? std::array<std::size_t, 2>{0x146AEB3, 0x146AF93} :
                                  stock3999 ? std::array<std::size_t, 2>{0x146ADE3, 0x146AEC3} :
                                              std::array<std::size_t, 2>{0x1444F53, 0x1445033};
    const auto angularSite = stock4090 ? 0x146B755U : stock4014 ? 0x14691A5U : stock3999 ? 0x14690D5U : 0x1443245U;
    const auto witnessCount = stock4090 ? 361U : stock4014 ? 357U : stock3999 ? 354U : 359U;
    if (std::array{core.range.target, core.limit.target, core.pull.target} != expectedScalars ||
        core.scopedPull.offset != (stock4090 ? 0x6D790FU : current ? 0x6D76DFU : 0x6BE66FU) ||
        core.activation.offset != (stock4090 ? 0x6D3D7CU : current ? 0x6D3B4CU : 0x6BAAECU) ||
        core.clock[0].instruction != (stock4090 ? 0x6D4945U : current ? 0x6D4715U : 0x6BB6B5U) ||
        core.clock[1].instruction != (stock4090 ? 0x6D67BCU : current ? 0x6D658CU : 0x6BD51CU) ||
        core.clockMemberShift != 0x10 || plan.angularSite != angularSite ||
        plan.selectedReturns != expectedReturns || plan.witnesses.size() != witnessCount) {
        std::fprintf(stderr, "CDAL core differs from the audited %s native plan (%zu witnesses)\n",
                     stockBuild, plan.witnesses.size());
        return 1;
    }
    std::printf("PASS core plan and %zu retry witnesses on %s\n", plan.witnesses.size(), stockBuild);

    axiom::native::Roles identity;
    const auto initialize = [&](axiom::native::Roles& roles) {
        return roles.Initialize(g_gameBase, g_gameSize, nt.OptionalHeader.ImageBase);
    };
    const auto rayFilter = stock4090 ? 0x6C4566U : current ? 0x6C4336U : 0x6AB2B7U;
    const auto sweepFilter = stock4090 ? 0x6C600EU : current ? 0x6C5DDEU : 0x6ACD7EU;
    const auto stockFilter = current ? 0x71U : 0x70U;
    uint32_t rayImmediate = 0, sweepImmediate = 0;
    std::memcpy(&rayImmediate, image + rayFilter + 6, sizeof(rayImmediate));
    std::memcpy(&sweepImmediate, image + sweepFilter + 3, sizeof(sweepImmediate));
    if (!initialize(identity) || !identity.NativeIdentityCurrent() || identity.QueryFilter() != stockFilter ||
        rayImmediate != stockFilter || sweepImmediate != stockFilter ||
        identity.Address(axiom::native::Role::RayQueryFilterStore) != g_gameBase + rayFilter ||
        identity.Address(axiom::native::Role::SweepQueryFilterStore) != g_gameBase + sweepFilter) {
        std::fprintf(stderr, "Stock PE targeting profile and verified query-filter writes disagree (role %u)\n",
                     static_cast<unsigned>(identity.FailedRole()));
        return 1;
    }
    std::printf("PASS unique native targeting profile and matching ray/sweep filter 0x%X on %s\n",
                identity.QueryFilter(), stockBuild);
    for (const auto& site : targetingSites) {
        const auto expected = expectedRva(site);
        if (!cdal_build_supports(site.id, 0) || cdal::address(site.id) != g_gameBase + expected) return 1;
    }

    const auto& layout = identity.Layout();
    if (std::array{layout.phase, layout.stateStride, layout.attachmentStride, layout.attachmentKind,
                   layout.attachmentDistance, layout.waypoints, layout.controlContext, layout.contextToken,
                   layout.actorToken, layout.localFlag, layout.allocatorTls} !=
        std::array{0xA5CU, 0x1A0U, 0x430U, 0x168U, 0x4C8U, 0xD88U, 0x30U, 0x58U, 0xA0U, 0x94U, 0x20EU}) return 1;
    std::puts("PASS all 11 runtime targeting member offsets match the stock operands");

    if (nativeRefusal) {
        const auto at = [](uint32_t id) { return reinterpret_cast<const uint8_t*>(cdal::address(id)); };
        const auto coreRefused = [] { return ResolveCorePlan().refusal != nullptr; };
        if (stock4090 || stock4014) {
            const auto expectedRelay = stock4090 ? 0x3912220U : 0x390F990U;
            const auto terminal = stock4090 ? 0x100D8630U : 0xFB8E0F0U;
            const auto range = cdal::address(component::UpdateSpatialState) - g_gameBase;
            const auto relay = saf_core::DirectCallTarget(g_image, range + 0xBDE);
            if (relay != expectedRelay || image[relay] != 0xE9 ||
                saf_adaptive::DecodeRelative(relay + 1, image + relay + 1) != terminal ||
                !RefusesChangedByte(image + relay + 1, PAGE_EXECUTE_WRITECOPY, coreRefused) || coreRefused() ||
                !RefusesChangedByte(image + terminal, PAGE_EXECUTE_WRITECOPY, coreRefused) || coreRefused()) {
                std::fputs("Stock range relay or terminal owner check failed\n", stderr);
                return 1;
            }
            std::puts("PASS range lookup rejects changed relay and terminal entry, then accepts restoration");
        }
        if (stock4090) {
            const auto relay = saf_core::DirectCallTarget(g_image, 0x6C4D2E);
            if (relay != 0x3F56E0 || saf_core::DirectCallTarget(g_image, 0x14C0EBD) != relay ||
                image[relay] != 0xE9 || saf_adaptive::DecodeRelative(relay + 1, image + relay + 1) != 0x881F020 ||
                at(physics::HitRecordArray_Grow) != image + 0x881F020) return 1;
            for (const auto rva : {0x6C4D2FU, 0x3F56E1U, 0x881F020U}) {
                if (!RefusesChangedByte(image + rva, PAGE_EXECUTE_WRITECOPY, coreRefused) || coreRefused())
                    return 1;
            }
            saf_adaptive::Owners rows(g_image);
            if (!rows.Read()) return 1;
            for (const auto entry : {0x100D8630U, 0x881F020U}) {
                const auto* row = rows.Find(entry, 1);
                if (!row || row->begin != entry ||
                    !RefusesChangedByte(image + row->unwind, PAGE_WRITECOPY, coreRefused) || coreRefused())
                    return 1;
            }
            std::puts("PASS 4090 range and resize share the grow relay and reject changed entries and unwind data");
            // Include the embedded range dispatch table, activation, clocks and angular helper.
            for (const auto rva : {0x6C5925U, 0x6D3D7CU, 0x6D4945U, 0x6D494FU, 0x6D67BCU,
                                   0x6D67C5U, 0x146B755U, 0x146EB4FU, 0x146D48DU}) {
                if (!RefusesChangedByte(image + rva, PAGE_EXECUTE_WRITECOPY, coreRefused) || coreRefused())
                    return 1;
            }
            std::puts("PASS 4090 range table, activation, clock and Straight Pull mutations refused");
        }
        for (const auto* byte : {at(angular::UpdateLoopCall) + 1, at(angular::AngularApply_Call) + 6,
                                 at(angular::AltAngularCorrection_Call) + 1,
                                 at(angular::AltAngularCorrection_FlagTest) + 6}) {
            if (!RefusesChangedByte(byte, PAGE_EXECUTE_WRITECOPY, coreRefused) || coreRefused()) {
                std::fputs("Changed angular call or flag test accepted, or restored bytes refused\n", stderr);
                return 1;
            }
        }
        const auto table = identity.Address(axiom::native::Role::CatchComponentVTable);
        const auto edgeRefused = [&] { return !identity.NativeIdentityCurrent(); };
        const auto checkIdentity = [&](const uint8_t* address, DWORD protection) {
            MEMORY_BASIC_INFORMATION before{}, after{};
            VirtualQuery(address, &before, sizeof(before));
            const uint8_t original = *address;
            const bool refused = RefusesChangedByte(address, protection, edgeRefused);
            VirtualQuery(address, &after, sizeof(after));
            const bool restored = identity.NativeIdentityCurrent();
            if (!refused || !restored) {
                std::fprintf(stderr, "mutation at 0x%llX refused=%d restored=%d bytes=%02X/%02X protect=%lX/%lX region=%zu/%zu\n",
                             static_cast<unsigned long long>(address - image), refused, restored,
                             original, *address, before.Protect, after.Protect, before.RegionSize, after.RegionSize);
                return false;
            }
            return true;
        };
        if (!checkIdentity(reinterpret_cast<const uint8_t*>(table + 46 * sizeof(uintptr_t)), PAGE_WRITECOPY)) return 1;
        for (const auto id : {component::Ctor_VptrInit, component::Dtor_VptrTeardown}) {
            if (!checkIdentity(at(id) + 3, PAGE_EXECUTE_WRITECOPY) ||
                !checkIdentity(at(id) + 7, PAGE_EXECUTE_WRITECOPY)) return 1;
        }
        for (const auto id : {component::UpdateSpatialState_BodyLookupCall,
                              component::UpdateRequestMode1_BodyLookupCall,
                              slots::Slot33_DispatcherCall, frame::Slot1_DispatcherCall,
                              component::DispatchCatch_Case5Call}) {
            if (!checkIdentity(at(id) + 1, PAGE_EXECUTE_WRITECOPY) ||
                !checkIdentity(at(id) - 1, PAGE_EXECUTE_WRITECOPY)) return 1;
        }
        std::puts("PASS all nine public witnesses reject changed native bytes and accept restoration");
        std::puts("PASS catch-component vtable slot 46 rejects changes and accepts restoration");
        const auto profileRefused = [&] {
            axiom::native::Roles fresh;
            return !initialize(fresh) && fresh.QueryFilter() == 0 &&
                   !fresh.Address(axiom::native::Role::Primary) && !identity.NativeIdentityCurrent();
        };
        if (stock4090) {
            for (const auto rva : {0x6C4D2FU, 0x14C0EBEU, 0x3F56E1U, 0x881F020U, 0x881F045U,
                                   0x881F063U, 0x881F065U, 0x881F0CAU, 0x881F140U, 0x881F14EU, 0x881F155U}) {
                if (!RefusesChangedByte(image + rva, PAGE_EXECUTE_WRITECOPY, profileRefused) ||
                    !identity.NativeIdentityCurrent()) {
                    std::fprintf(stderr, "Grow path mutation or restoration failed at 0x%X\n", rva);
                    return 1;
                }
            }
            std::puts("PASS 4090 grow calls, relay, entry, TLS, capacity branch and allocator edges fail closed");
        }
        for (const auto& site : targetingSites) {
            const auto expected = expectedRva(site);
            // Switch the parent path's component source register while leaving its LEA and call intact.
            const auto byteOffset = site.id == component::UpdateStateWrapper_ParentPathArgSetup ? 6U : 0U;
            if (!RefusesChangedByte(image + expected + byteOffset, PAGE_EXECUTE_WRITECOPY, profileRefused) ||
                !identity.NativeIdentityCurrent()) {
                std::fprintf(stderr, "Published targeting site %u accepted changed native bytes\n", site.id);
                return 1;
            }
        }
        std::puts("PASS all 15 targeting code sites reject mutations and accept restoration");
        for (const auto field : {rayFilter + 6, sweepFilter + 3}) {
            axiom::native::Roles restored;
            if (!RefusesChangedByte(image + field, PAGE_EXECUTE_WRITECOPY, profileRefused) ||
                !initialize(restored) || !identity.NativeIdentityCurrent()) {
                std::fprintf(stderr, "Changed query-filter instruction field 0x%X accepted or restoration refused\n", field);
                return 1;
            }
        }
        if (!current && !checkIdentity(reinterpret_cast<const uint8_t*>(table - sizeof(uintptr_t)), PAGE_WRITECOPY)) return 1;
        std::puts("PASS each query-filter write rejects changes and accepts restoration; RTTI enforced on the RTTI profile");

        constexpr auto constructorRefusal = "native range, limit or pull constructor changed";
        constexpr auto alignmentRefusal = "range or pull CDAL operands disagree with the native scalars";
        if (!CheckScalarDisplacement(plan, 4, false, nullptr) ||
            !CheckScalarDisplacement(plan, 4, true, constructorRefusal) ||
            !CheckScalarDisplacement(plan, 2, false, alignmentRefusal) ||
            !CheckScalarDisplacement(plan, 24, false, constructorRefusal) ||
            !CheckScalarDisplacement(plan, -0x34, false, constructorRefusal)) {
            std::fputs("Shared moved scalar member or refusal of invalid displacement behaved incorrectly\n", stderr);
            return 1;
        }
        std::puts("PASS shared moved scalar accepted; mismatched, unaligned and out-of-bounds member moves refused");

        const auto ranges = std::array{core.range.target, core.limit.target, core.pull.target};
        const auto constructorRefused = [&] {
            const auto mutated = ResolveCorePlan();
            return mutated.refusal && std::string_view(mutated.refusal) == constructorRefusal;
        };
        saf_adaptive::Owners owners(g_image);
        if (!owners.Read()) return 1;
        size_t constructorCount = 0;
        for (const auto& witness : plan.witnesses) {
            const auto writer = ConstructorWriter(witness);
            if (!writer) continue;
            const auto field = writer + 4;
            const auto target = saf_adaptive::DecodeRelative(field, image + field);
            if (std::ranges::find(ranges, target) == ranges.end()) continue;
            ++constructorCount;
            const auto* owner = owners.Find(witness.rva, witness.bytes.size());
            if (!owner) return 1;
            const bool split = stock4090 && target == core.limit.target;
            if (witness.bytes.size() != (split ? 62U : 55U)) return 1;
            if (split) {
                const auto operand = saf_adaptive::DecodeRelative(writer - 39, image + writer - 39);
                if (writer != 0x801E10E || operand != 0x11564152 ||
                    !saf_adaptive::ObservedBytes(plan, operand, sizeof(uint32_t))) return 1;
                for (const auto rva : {writer - 42, writer - 40, writer - 39, operand}) {
                    if (!RefusesChangedByte(image + rva, PAGE_EXECUTE_WRITECOPY, constructorRefused) ||
                        ResolveCorePlan().refusal) return 1;
                }
                std::puts("PASS 4090 split limit key rejects changed opcode, addressing and source bytes");
            }
            const auto constant = saf_adaptive::DecodeRelative(writer - 4, image + writer - 4);
            for (const auto rva : {witness.rva + 8, writer - 32, writer - 27, writer - 22, writer - 19,
                                   writer - 15, writer + 4}) {
                if (!RefusesChangedByte(image + rva, PAGE_EXECUTE_WRITECOPY, constructorRefused) ||
                    ResolveCorePlan().refusal) return 1;
            }
            for (const auto rva : {constant, static_cast<size_t>(owner->unwind)}) {
                if (!RefusesChangedByte(image + rva, PAGE_WRITECOPY, constructorRefused) ||
                    ResolveCorePlan().refusal) return 1;
            }
        }
        if (constructorCount != ranges.size()) return 1;
        std::puts("PASS changed stock keys, object links, vptr context, writers, constants and unwind witnesses refused");
        return 0;
    }

    g_logPath = (config_root / "SAF-CDAL-integrated.log").string();
    g_iniPath = resolve().string();
    {
        std::ofstream ini(g_iniPath, std::ios::binary | std::ios::trunc);
        ini << "\xEF\xBB\xBF[AxiomForce]\r\nEnabled=1\r\nInstantAxiom=1\r\n"
               "StraightPull=1\r\nPullNorm=1000 ; preserved\r\n";
        if (!ini) return 2;
    }

    struct StockPatch {
        size_t offset;
        std::vector<uint8_t> bytes;
    };
    std::vector<StockPatch> stockPatches;
    const auto savePatch = [&](size_t offset, size_t width) {
        if (!g_image.Code(offset, width) || !saf_cdal::VerifiedPatchSpan(g_gameBase + offset, width)) return false;
        stockPatches.push_back({offset, {image + offset, image + offset + width}});
        return true;
    };
    for (const auto& operand : core.scopedRange) {
        if (!savePatch(operand.offset, operand.size)) return 1;
    }
    if (!savePatch(core.scopedPull.offset, core.scopedPull.size) ||
        !savePatch(core.activation.offset, core.activation.size)) return 1;
    constexpr uint32_t catchInputs[]{
        component::CatchRange0_Load, cdal::ids::RemoteCatchFunctions::ClampA_DistanceLimit,
        cdal::ids::RemoteCatchFunctions::ClampB_DistanceLimit, cdal::ids::RemoteCatchFunctions::BuildCatchQuery_RangeLoad,
    };
    for (const auto id : catchInputs) {
        const auto address = saf_cdal::ExactAddress(id);
        if (address < g_gameBase || !savePatch(address - g_gameBase, 8)) return 1;
    }

    // Model the three constructor-initialized values in this isolated copy.
    const std::array scalars{std::pair{core.range.target, 256.f}, std::pair{core.limit.target, 20.f},
                             std::pair{core.pull.target, 40.f}};
    const auto pullOperand = core.scopedPull.offset;
    for (const auto& scalar : scalars) {
        const auto at = const_cast<std::uint8_t*>(image) + scalar.first;
        MEMORY_BASIC_INFORMATION section{};
        if (!VirtualQuery(at, &section, sizeof(section)) || section.Type != MEM_IMAGE ||
            (section.Protect != PAGE_READWRITE && section.Protect != PAGE_WRITECOPY)) return 2;
        std::memcpy(at, &scalar.second, sizeof(float));
    }
    BindCorePlan(std::move(plan));
    saf_targeting::PrepareMappedImage(Log, g_gameBase, g_gameSize, nt.OptionalHeader.ImageBase);
    LoadAndApply();
    ServiceUnifiedTargeting();
    if (SAFOwnedPatchStateV1.ownedMask != 0x17F || !g_straightPolicy.load() || !g_instantPolicy.load() ||
        !saf_targeting::MappedImageFeaturesReady() || ReadAppliedPullSpeed() != 40.f) {
        std::fprintf(stderr, "production path refused hook, patch, or policy: mask=0x%x, %s\n",
                     SAFOwnedPatchStateV1.ownedMask, cdal::last_error().c_str());
        return 1;
    }
    std::printf("PASS production core, crosshair targeting, obstacle correction and tether groups on mapped %s\n", stockBuild);

    const auto redirectsTo = [](uintptr_t field, const float* expected) {
        int32_t displacement = 0;
        std::memcpy(&displacement, reinterpret_cast<const void*>(field), sizeof(displacement));
        return field + sizeof(displacement) + displacement == reinterpret_cast<uintptr_t>(expected);
    };
    const auto routingCurrent = [&] {
        if (!g_configuredRange || *g_configuredRange != 50000.f || !g_configuredPull ||
            !redirectsTo(g_gameBase + pullOperand, g_configuredPull)) return false;
        for (const auto field : rangeOperands)
            if (!redirectsTo(g_gameBase + field, g_configuredRange)) return false;
        for (const auto id : catchInputs) {
            const auto site = saf_cdal::ExactAddress(id);
            if (!site || !redirectsTo(site + 4, g_configuredRange)) return false;
        }
        for (const auto& [rva, value] : scalars)
            if (std::memcmp(image + rva, &value, sizeof(value))) return false;
        return true;
    };
    if (!routingCurrent()) return 1;
    std::puts("PASS six range, four targeting and one pull operands use private values with stock scalars intact");

    if (!CheckAngularPolicy(expectedReturns[0], true) || !CheckAngularPolicy(expectedReturns[1], false) ||
        !CheckAngularPolicy(cdal::address(cdal::ids::Unclassified::CallsAcquireFromSuperAxiomForce24_Read)
                            - g_gameBase + 23, false)) return 1;
    std::puts("PASS Straight Pull suppresses only the ordinary caller in synthetic CDAL contexts");

    const cmm_ini::detail::Edit edit{"AxiomForce", "StraightPull", "0"};
    if (cmm_ini::detail::SaveIni(std::filesystem::path(g_iniPath).wstring(), std::array{edit}) !=
        cmm_ini::detail::SaveResult::Saved) return 1;
    LoadAndApply();
    ServiceUnifiedTargeting();
    CmmSettingsCache cache;
    std::array<cmm_ini::Value, std::size(kCmmFields)> settings;
    if (!routingCurrent() || g_straightPolicy.load() || !CheckAngularPolicy(expectedReturns[0], false) ||
        !g_instantPolicy.load() || g_recovery.pending ||
        !ReadCmmSettings(&cache, settings.data(), settings.size()) ||
        settings[2].value != 0 || settings[3].value != 1000 || settings[4].value != 1000) return 1;
    cmm_ini::detail::Snapshot legacy_after, adjacent_after;
    if (!cmm_ini::detail::ReadSnapshot(legacy_ini.wstring(), legacy_after) ||
        !cmm_ini::detail::ReadSnapshot(cdal_module_ini.wstring(), adjacent_after) ||
        legacy_after.bytes != "[AxiomForce]\r\nPullSpeed=17\r\n" ||
        adjacent_after.bytes != "[AxiomForce]\r\nPullSpeed=23\r\n") return 1;
    std::puts("PASS existing CMM INI editor and readback through the CDAL build's normal reload");

    ApplyConfig disabled{};
    disabled.enabled = false;
    const auto targeting = saf_targeting::Sync({});
    if (targeting != saf_targeting::Result::Inactive || !ApplyBatch(disabled, kAllFeatureBits, 0, false) ||
        SAFOwnedPatchStateV1.ownedMask || g_straightPolicy.load() || g_instantPolicy.load()) return 1;
    for (std::uint32_t i = 0; i < cdal_hook_count(); ++i) {
        cdal_hook_info info{};
        info.struct_size = sizeof(info);
        if (cdal_hook_at(i, &info) != CDAL_OK || info.kind == CDAL_HOOK_PATCH) return 1;
    }
    for (const auto& patch : stockPatches) {
        if (std::memcmp(image + patch.offset, patch.bytes.data(), patch.bytes.size())) {
            std::fprintf(stderr, "Original patch bytes differ after disable at RVA 0x%zX\n", patch.offset);
            return 1;
        }
    }
    std::printf("PASS disabling restores all %zu owned game patch spans byte-for-byte and pauses gameplay policies\n",
                stockPatches.size());
    return 0;
}
