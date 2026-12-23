#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

// The core policy callbacks and patch writer consume the native plan's data.
namespace native {

struct Range {
    std::size_t offset = 0;
    std::size_t size = 0;
};

struct Image {
    const std::uint8_t* bytes = nullptr;
    std::size_t size = 0;
    std::vector<Range> code;
    std::vector<Range> writable;
    std::vector<Range> readable;
    Range exceptions{};

    bool Code(std::size_t offset, std::size_t count) const {
        return Contains(code, offset, count);
    }

    bool Data(std::size_t offset, std::size_t count) const {
        return Contains(writable, offset, count) && !Code(offset, count);
    }

    bool Readable(std::size_t offset, std::size_t count) const {
        return Contains(readable, offset, count);
    }

private:
    bool Contains(const std::vector<Range>& ranges, std::size_t offset, std::size_t count) const {
        if (offset >= size || count > size - offset) return false;
        for (const auto& range : ranges) {
            if (offset >= range.offset && offset - range.offset < range.size &&
                count <= range.size - (offset - range.offset)) return true;
        }
        return false;
    }
};

struct Binding {
    std::size_t matches = 0;
    std::size_t instruction = 0;
    std::size_t target = 0;
    bool valid = false;
};

struct CodePatch {
    Binding binding;
    std::size_t offset = 0;
    std::size_t size = 0;
    std::array<std::uint8_t, 16> original{};
    std::array<std::uint8_t, 16> patch{};
    bool canRestore = false;
};

struct Result {
    Binding range;
    Binding limit;
    Binding pull;
    std::array<CodePatch, 6> scopedRange{};
    std::array<Binding, 2> clock{};
    std::uint32_t clockElapsedOffset = 0;
    std::uint8_t clockMemberShift = 0;
    CodePatch scopedPull{};
    CodePatch activation;
    CodePatch reel;
    CodePatch propell;
};

inline constexpr std::uint8_t kShiftedClockMembers = 0x10;

} // namespace native
