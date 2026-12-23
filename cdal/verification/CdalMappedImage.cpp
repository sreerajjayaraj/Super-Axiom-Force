#include "GameMidHook.h"
#include <cstdio>
#include <vector>

int wmain(int argc, wchar_t** argv) {
    if (argc != 3) return 2;
    const HANDLE file = CreateFileW(argv[1], GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (file == INVALID_HANDLE_VALUE) return 2;
    const HANDLE mapping = CreateFileMappingW(file, nullptr, PAGE_READONLY | SEC_IMAGE, 0, 0, nullptr);
    CloseHandle(file);
    if (!mapping) return 2;
    const auto base = reinterpret_cast<std::uintptr_t>(MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0));
    CloseHandle(mapping);
    if (!base) return 2;
    const auto& dos = *reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    const auto& nt = *reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos.e_lfanew);
    const auto size = nt.OptionalHeader.SizeOfImage;
    const saf_hooks::Image image{base, size};

    cdal::Options options;
    options.module_base = reinterpret_cast<const std::uint8_t*>(base);
    options.module_size = size;
    options.directory = argv[2];
    std::string error;
    if (!saf_cdal::Open(error, options)) {
        std::fprintf(stderr, "Exact public CDAL init: %s\n", error.c_str());
        return 1;
    }

    std::vector<std::unique_ptr<saf_hooks::MidHook>> hooks;
    std::vector<std::vector<std::uint8_t>> originals;
    for (const auto& site : saf_cdal::kMidSites) {
        const auto address = cdal::address(site.id);
        if (!address || !saf_cdal::Available(site.group)) {
            std::fprintf(stderr, "missing public site %u\n", site.id);
            return 1;
        }
        const auto* first = reinterpret_cast<const std::uint8_t*>(address);
        std::size_t width = *first == 0x0F ? 6 : 5;
        if (site.id == cdal::ids::IndexedFadeState::AdvanceExternalFade_ReelClockStore) width = 10;
        if (site.id == cdal::ids::IndexedFadeState::AdvanceFade_PropellClockStore) width = 9;
        originals.emplace_back(first, first + width);
        saf_hooks::PreparationFailure failure{};
        auto hook = saf_hooks::Prepare(image, address, originals.back(), +[](cdal_context&) {}, &failure);
        if (!hook || !saf_hooks::Enable(image, *hook)) {
            std::fprintf(stderr, "failed at RVA 0x%llx, public site %u, %s / %s\n",
                         static_cast<unsigned long long>(address - base),
                         site.id, failure.stage ? failure.stage : "CDAL install", cdal::last_error().c_str());
            return 1;
        }
        hooks.push_back(std::move(hook));
    }
    std::printf("PASS %zu CDAL midhooks installed together on mapped build %s\n", hooks.size(), cdal::build().c_str());
    for (std::size_t i = hooks.size(); i > 0; --i) {
        auto& hook = hooks[i - 1];
        const auto& original = originals[i - 1];
        hook->reset();
        if (!saf_hooks::CheckOriginal(hook->target_address(), original)) return 1;
    }
    if (cdal_hook_count() != 0) return 1;
    std::puts("PASS all 22 callbacks removed and original instruction spans preserved by CDAL pass-through");
    return 0;
}
