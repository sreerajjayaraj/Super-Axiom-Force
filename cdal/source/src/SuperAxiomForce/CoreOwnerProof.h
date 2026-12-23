#pragma once

#include "CoreNativeTypes.h"
#include <algorithm>
#include <array>
#include <cstring>
#include <iterator>
#include <span>
#include <utility>

namespace saf_adaptive {

enum class Ref : uint8_t { ReadOnly, Writable, ExecutableData, ImageBase, FunctionStart, FunctionLabel, Leaf, LeafJump };

struct Field {
    uint16_t offset;
    uint8_t trailingBytes;
    Ref kind;
    uint8_t width;
    uint16_t targetOffset = 0;
    uint64_t prefix = 0;
    uint64_t prefixMask = 0;
    uint32_t targetSize = 0;
    uint16_t targetUnwindSize = 0;
    uint64_t targetUnwindHash = 0;
};

struct Profile {
    uint16_t anchorOffset, size;
    uint64_t bodyHash;
    uint16_t unwindSize;
    uint64_t unwindHash;
    const Field* fields;
    size_t fieldCount;
};

} // namespace saf_adaptive

#include "OwnerContracts.generated.h"

namespace saf_adaptive {

struct RuntimeOwner { uint32_t begin, end, unwind; };
static_assert(sizeof(RuntimeOwner) == 12);

struct Witness {
    size_t rva;
    std::vector<uint8_t> bytes;
    unsigned mask;
};

struct Plan {
    native::Result bindings;

    size_t angularSite = 0;
    std::array<size_t, 2> selectedReturns{};
    std::vector<Witness> witnesses;
    const char* refusal = "unresolved";
};

inline uint64_t Fingerprint(const uint8_t* bytes, size_t count) {
    uint64_t hash = 14695981039346656037ULL;
    for (size_t i = 0; i < count; ++i) hash = (hash ^ bytes[i]) * 1099511628211ULL;
    return hash;
}

inline void AddWitness(Plan& plan, size_t at, const uint8_t* bytes, size_t count, unsigned mask) {
    const auto existing = std::find_if(plan.witnesses.begin(), plan.witnesses.end(), [&](const Witness& witness) {
        return witness.rva == at && witness.bytes.size() == count && !std::memcmp(witness.bytes.data(), bytes, count);
    });
    if (existing != plan.witnesses.end()) existing->mask |= mask;
    else plan.witnesses.push_back({at, {bytes, bytes + count}, mask});
}

inline const uint8_t* ObservedBytes(const Plan& plan, size_t rva, size_t count) {
    for (const auto& witness : plan.witnesses) {
        if (rva >= witness.rva && rva - witness.rva <= witness.bytes.size() &&
            count <= witness.bytes.size() - (rva - witness.rva)) return witness.bytes.data() + (rva - witness.rva);
    }
    return nullptr;
}

inline size_t DecodeRelative(size_t field, const uint8_t* bytes) {
    if (!bytes) return SIZE_MAX;
    int32_t displacement = 0;
    std::memcpy(&displacement, bytes, sizeof(displacement));
    const auto target = static_cast<int64_t>(field) + 4 + displacement;
    return target >= 0 ? static_cast<size_t>(target) : SIZE_MAX;
}

inline size_t ObservedTarget(const Plan& plan, size_t field) {
    return DecodeRelative(field, ObservedBytes(plan, field, sizeof(int32_t)));
}

class Owners {
    const native::Image& image_;
    std::vector<RuntimeOwner> rows_;

    struct Destination {
        size_t rva = 0;
        uint64_t prefix = 0;
        const RuntimeOwner* owner = nullptr;
        std::vector<uint8_t> unwind;
        size_t veneerRva = SIZE_MAX;
        std::array<uint8_t, 5> veneer{};
    };

    const RuntimeOwner* Containing(size_t anchor) const {
        const auto upper = std::upper_bound(rows_.begin(), rows_.end(), anchor,
            [](size_t rva, const RuntimeOwner& row) { return rva < row.begin; });
        return upper != rows_.begin() && anchor < std::prev(upper)->end ? &*std::prev(upper) : nullptr;
    }

    bool ReferenceMatches(size_t rva, const Field& field, Destination& captured) const {
        switch (field.kind) {
        case Ref::ImageBase: return rva == 0;
        case Ref::ReadOnly: return image_.Readable(rva, field.width) &&
            !image_.Data(rva, field.width) && !image_.Code(rva, field.width);
        case Ref::Writable: return image_.Data(rva, field.width);
        case Ref::ExecutableData: return image_.Code(rva, field.width);
        default: break;
        }
        if (field.kind == Ref::LeafJump) {
            // The range CALL enters an ownerless tail jump to a proven function entry.
            // Bytes after the jump are outside the relay's instruction span.
            if (!image_.Code(rva, captured.veneer.size()) || Containing(rva) ||
                Containing(rva + captured.veneer.size() - 1)) return false;
            std::memcpy(captured.veneer.data(), image_.bytes + rva, captured.veneer.size());
            if (captured.veneer[0] != 0xE9) return false;
            captured.veneerRva = rva;
            rva = DecodeRelative(rva + 1, captured.veneer.data() + 1);
        }
        if (!image_.Code(rva, (std::max)(sizeof(captured.prefix), static_cast<size_t>(field.width)))) return false;
        const auto* destination = Containing(rva);
        if (field.kind == Ref::Leaf ? destination != nullptr :
            !destination || rva - destination->begin != field.targetOffset ||
            destination->end - destination->begin != field.targetSize) return false;
        captured.rva = rva;
        std::memcpy(&captured.prefix, image_.bytes + rva, sizeof(captured.prefix));
        if ((captured.prefix & field.prefixMask) != field.prefix) return false;
        if (destination) {
            const size_t unwind = destination->unwind;
            if (!field.targetUnwindSize || !image_.Readable(unwind, field.targetUnwindSize) ||
                image_.Code(unwind, field.targetUnwindSize) || image_.Data(unwind, field.targetUnwindSize)) return false;
            captured.owner = destination;
            captured.unwind.assign(image_.bytes + unwind, image_.bytes + unwind + field.targetUnwindSize);
            if (Fingerprint(captured.unwind.data(), captured.unwind.size()) != field.targetUnwindHash) return false;
        }
        return true;
    }
public:
    explicit Owners(const native::Image& image) : image_(image) {}

    bool Read() {
        const auto span = image_.exceptions;
        if (!span.size || span.size % sizeof(RuntimeOwner) || !image_.Readable(span.offset, span.size) ||
            image_.Code(span.offset, span.size) || image_.Data(span.offset, span.size)) return false;
        rows_.resize(span.size / sizeof(RuntimeOwner));
        std::memcpy(rows_.data(), image_.bytes + span.offset, span.size);
        uint32_t previousEnd = 0;
        for (const auto& row : rows_) {
            if (row.begin < previousEnd || row.begin >= row.end || row.end > image_.size ||
                !row.unwind || row.unwind >= image_.size) return false;
            previousEnd = row.end;
        }
        return true;
    }

    const RuntimeOwner* Find(size_t anchor, size_t count) const {
        const auto* row = Containing(anchor);
        if (!row || count > row->end - anchor || !image_.Code(row->begin, row->end - row->begin)) return nullptr;
        return row;
    }

    void Record(Plan& plan, const RuntimeOwner& row, unsigned mask) const {
        const size_t rva = image_.exceptions.offset + sizeof(RuntimeOwner) * static_cast<size_t>(&row - rows_.data());
        const auto* copy = reinterpret_cast<const uint8_t*>(&row);
        AddWitness(plan, rva, copy, sizeof(row), mask);
    }

    template<size_t N>
    const RuntimeOwner* Prove(Plan& plan, size_t anchor, const Profile (&profiles)[N], unsigned mask) const {
        const auto* row = Find(anchor, 1);
        if (!row) return nullptr;
        for (const auto& profile : profiles) {
            if (anchor - row->begin != profile.anchorOffset || row->end - row->begin != profile.size ||
                !image_.Readable(row->unwind, profile.unwindSize) || image_.Code(row->unwind, profile.unwindSize) ||
                image_.Data(row->unwind, profile.unwindSize)) continue;
            const uint8_t* raw = image_.bytes + row->begin;
            const uint8_t* unwind = image_.bytes + row->unwind;
            std::vector<uint8_t> body(raw, raw + profile.size);
            std::vector<uint8_t> info(unwind, unwind + profile.unwindSize);
            if (Fingerprint(info.data(), info.size()) != profile.unwindHash) continue;
            auto normalized = body;
            std::vector<Destination> destinations;
            bool valid = true;
            for (size_t i = 0; i < profile.fieldCount; ++i) {
                const auto& field = profile.fields[i];
                int32_t displacement = 0;
                std::memcpy(&displacement, body.data() + field.offset, sizeof(displacement));
                const auto target = static_cast<int64_t>(row->begin) + field.offset + 4 + field.trailingBytes + displacement;
                if (target < 0 || static_cast<uint64_t>(target) >= image_.size) { valid = false; break; }
                Destination captured;
                if (!ReferenceMatches(static_cast<size_t>(target), field, captured)) { valid = false; break; }
                if (field.prefixMask) destinations.push_back(std::move(captured));
                std::memset(normalized.data() + field.offset, 0, 4);
            }
            if (!valid || Fingerprint(normalized.data(), normalized.size()) != profile.bodyHash) continue;
            Record(plan, *row, mask);
            plan.witnesses.push_back({row->begin, std::move(body), mask});
            plan.witnesses.push_back({row->unwind, std::move(info), mask});
            for (const auto& destination : destinations) {
                if (destination.veneerRva != SIZE_MAX)
                    AddWitness(plan, destination.veneerRva, destination.veneer.data(), destination.veneer.size(), mask);
                if (destination.owner) {
                    Record(plan, *destination.owner, mask);
                    AddWitness(plan, destination.owner->unwind, destination.unwind.data(), destination.unwind.size(), mask);
                }
                AddWitness(plan, destination.rva, reinterpret_cast<const uint8_t*>(&destination.prefix), sizeof(uint64_t), mask);
            }
            return row;
        }
        return nullptr;
    }
};

} // namespace saf_adaptive
