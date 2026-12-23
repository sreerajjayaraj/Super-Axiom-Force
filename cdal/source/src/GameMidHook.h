#pragma once

#include "CdalBinding.h"
#include <algorithm>
#include <array>
#include <cstring>
#include <memory>
#include <span>

namespace saf_hooks {

using Context = cdal_context;
using Xmm = cdal_xmm;
using MidHookFn = void (*)(Context&);

struct Image {
    uintptr_t base = 0;
    size_t size = 0;
    static constexpr DWORD type = MEM_IMAGE;
};

inline bool Executable(const Image& image, uintptr_t address, size_t length) {
    if (!image.base || !length || address < image.base || address - image.base >= image.size ||
        length > image.size - (address - image.base)) return false;
    MEMORY_BASIC_INFORMATION memory{};
    if (!VirtualQuery(reinterpret_cast<void*>(address), &memory, sizeof(memory)) ||
        memory.State != MEM_COMMIT || memory.Type != image.type ||
        reinterpret_cast<uintptr_t>(memory.AllocationBase) != image.base ||
        (memory.Protect != PAGE_EXECUTE_READ && memory.Protect != PAGE_EXECUTE_WRITECOPY)) return false;
    const auto offset = address - reinterpret_cast<uintptr_t>(memory.BaseAddress);
    return offset < memory.RegionSize && length <= memory.RegionSize - offset;
}

struct PreparationFailure {
    const char* stage = nullptr;
    MEMORY_BASIC_INFORMATION memory{};
    unsigned libraryType = 0;
    unsigned libraryDetail = 0;
};

struct InstalledSpan {
    std::uintptr_t address;
    std::vector<std::uint8_t> bytes;
};

inline std::vector<InstalledSpan>& InstalledSpans() {
    // The serial SAF worker is the sole installer and witness reader.
    static auto* const spans = new std::vector<InstalledSpan>;
    return *spans;
}

inline void AccountForInstalled(std::uintptr_t address, std::span<std::uint8_t> expected) {
    for (const auto& witness : InstalledSpans()) {
        const auto begin = std::max(address, witness.address);
        const auto end = std::min(address + expected.size(), witness.address + witness.bytes.size());
        if (begin < end) std::memcpy(expected.data() + (begin - address),
            witness.bytes.data() + (begin - witness.address), end - begin);
    }
}

class MidHook {
public:
    MidHook(const std::uintptr_t address, const std::span<const std::uint8_t> original,
            MidHookFn callback, const saf_cdal::HookSite& site)
        : address_(address), original_(original.begin(), original.end()), callback_(callback), site_(site) {}

    std::uintptr_t target_address() const { return address_; }
    const std::uint8_t* target() const { return reinterpret_cast<const std::uint8_t*>(address_); }
    const auto& original_bytes() const { return original_; }
    bool enabled() const { return static_cast<bool>(hook_); }
    void reset() { hook_.reset(); }

    bool Install() {
        std::string reason;
        if (cdal::address(site_.id) != address_) return false;
        hook_ = cdal::hooks::MidHook::create(site_.id, callback_, {saf_cdal::kOwner, 0}, &reason);
        if (!hook_) {
            saf_cdal::GroupFeature(site_.group).off(reason);
            return false;
        }
        // Confirm CDAL displaced exactly the checked instruction span.
        std::uint8_t byte = 0;
        std::uint32_t tail = 0, next = 0;
        if (cdal_read_original(address_ + original_.size() - 1, &byte, 1, &tail) == CDAL_OK && tail &&
            cdal_read_original(address_ + original_.size(), &byte, 1, &next) == CDAL_OK && !next) {
            auto& spans = InstalledSpans();
            const auto installed = std::ranges::find(spans, address_, &InstalledSpan::address);
            if (installed == spans.end()) {
                spans.push_back({address_, {target(), target() + original_.size()}});
            }
            return true;
        }
        hook_.reset();
        saf_cdal::GroupFeature(site_.group).off("shared hook span differs from the verified native instructions");
        return false;
    }

private:
    std::uintptr_t address_;
    std::vector<std::uint8_t> original_;
    MidHookFn callback_;
    saf_cdal::HookSite site_;
    cdal::hooks::MidHook hook_;
};

inline bool CheckOriginal(const std::uintptr_t address, const std::span<const std::uint8_t> original) {
    std::array<std::uint8_t, 16> actual{};
    return !original.empty() && original.size() <= actual.size() &&
        cdal_read_original(address, actual.data(), original.size(), nullptr) == CDAL_OK &&
        std::memcmp(actual.data(), original.data(), original.size()) == 0;
}

inline std::unique_ptr<MidHook> Prepare(const Image& image, const std::uintptr_t address,
    const std::span<const std::uint8_t> original, const MidHookFn callback, PreparationFailure* failure = nullptr) {
    const auto* site = saf_cdal::ResolveMid(address);
    if (!site || !Executable(image, address, original.size()) || !CheckOriginal(address, original)) {
        if (failure) {
            failure->stage = site ? "native-instructions" : "cdal-site";
            VirtualQuery(reinterpret_cast<const void*>(address), &failure->memory, sizeof(failure->memory));
        }
        return {};
    }
    return std::make_unique<MidHook>(address, original, callback, *site);
}

inline bool Enable(const Image& image, MidHook& hook) {
    return Executable(image, hook.target_address(), hook.original_bytes().size()) &&
        CheckOriginal(hook.target_address(), hook.original_bytes()) && hook.Install();
}
}
