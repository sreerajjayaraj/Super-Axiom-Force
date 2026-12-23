#include "SuperAxiomForce/CorePlan.h"

#include <cstdio>

namespace {

struct ScalarFixture {
    std::array<uint8_t, 0x700> bytes{};
    native::Image image{bytes.data(), bytes.size(), {{0x100, 0x320}}, {{0x480, 0x120}},
                        {{0x20, 0x6E0}}, {0x40, 3 * sizeof(saf_adaptive::RuntimeOwner)}};
    std::array<size_t, 3> variables{0x480, 0x4D0, 0x520};
    std::array<size_t, 3> stores{0x167, 0x267, 0x367};

    template<class T>
    void Write(size_t at, T value) {
        std::memcpy(bytes.data() + at, &value, sizeof(value));
    }

    void Rip(size_t at, size_t target) {
        Write(at, static_cast<int32_t>(target - (at + 4)));
    }

    void SetConstructor(size_t i, size_t store) {
        std::fill_n(bytes.begin() + (0x100 + i * 0x100), 0x95, uint8_t{0});
        constexpr std::array<uint8_t, 55> context{
            0x88,0x5C,0x24,0x20,0x33,0xD2,0x41,0xB8,0,0,0,0,
            0x48,0x8D,0x0D,0,0,0,0,0xE8,0,0,0,0,0x90,
            0x48,0x8D,0x05,0,0,0,0,0x48,0x89,0x05,0,0,0,0,
            0xC5,0xFA,0x10,0x05,0,0,0,0,0xC5,0xFA,0x11,0x05,0,0,0,0,
        };
        std::copy(context.begin(), context.end(), bytes.begin() + store - 47);
        constexpr uint32_t keys[]{0x8A220E76, 0x6DCE9B68, 0x2B0F7180};
        const auto object = variables[i];
        Write(store - 39, keys[i]);
        Rip(store - 32, object);
        Rip(store - 27, 0x100);
        Rip(store - 19, 0x610);
        Rip(store - 12, object);
        Rip(store - 4, 0x630 + i * 4);
        Rip(store + 4, object + 0x38);
        stores[i] = store;
    }

    void SetSplitLimit() {
        const auto store = stores[1];
        constexpr uint8_t prefix[]{
            0x88,0x5C,0x24,0x20,0x31,0xD2,0x41,0xB8,0x03,0x72,0x10,0xC4,0x44,0x2B,0x05,
        };
        std::copy(std::begin(prefix), std::end(prefix), bytes.begin() + store - 54);
        Rip(store - 39, 0x402);
        Write(0x402, uint32_t{0x5641D69B});
    }

    ScalarFixture() {
        constexpr uint32_t stock[]{0x43800000, 0x41A00000, 0x42200000};
        for (size_t i = 0; i < stores.size(); ++i) {
            const auto begin = static_cast<uint32_t>(0x100 + i * 0x100);
            const auto unwind = static_cast<uint32_t>(0x80 + i * 4);
            Write(0x40 + i * sizeof(saf_adaptive::RuntimeOwner),
                  saf_adaptive::RuntimeOwner{begin, begin + 0x95, unwind});
            Write(unwind, uint32_t{0x00040C11});
            Write(0x630 + i * 4, stock[i]);
            SetConstructor(i, stores[i]);
        }
    }

    bool Prove(const std::array<size_t, 3>& anchors) const {
        saf_adaptive::Owners owners(image);
        if (!owners.Read()) return false;
        saf_core::Plan plan{};
        plan.bindings.range.target = variables[0] + 0x38;
        plan.bindings.limit.target = variables[1] + 0x38;
        plan.bindings.pull.target = variables[2] + 0x38;
        return saf_core::ProveInitializers(image, owners, plan, variables, anchors);
    }
};

} // namespace

int main() {
    unsigned failures = 0;
    const auto expect = [&](bool condition, const char* label) {
        std::printf("%s %s\n", condition ? "PASS" : "FAIL", label);
        failures += !condition;
    };
    ScalarFixture scalar;
    expect(scalar.Prove(scalar.stores), "the three named constructor writers identify the stock scalars");
    auto wrong = scalar.stores;
    wrong[0] += 8;
    expect(!scalar.Prove(wrong), "a wrong public writer refuses even when the original constructor can still be scanned");
    wrong[0] = 0;
    expect(!scalar.Prove(wrong), "a missing public writer refuses");
    scalar.SetConstructor(0, 0x173);
    expect(scalar.Prove(scalar.stores), "the public writer can move to another instruction boundary in its native owner");
    const auto store = scalar.stores[0];
    scalar.Rip(store + 4, scalar.variables[0] + 0x3C);
    expect(!scalar.Prove(scalar.stores), "the writer must target the same scalar proven by its runtime operand");
    scalar.Rip(store + 4, scalar.variables[0] + 0x38);
    scalar.Write(store - 39, uint32_t{0});
    expect(!scalar.Prove(scalar.stores), "the enclosing constructor must supply its own key");
    scalar.SetConstructor(0, store);
    scalar.Write(0x630, uint32_t{0x42200000});
    expect(!scalar.Prove(scalar.stores), "an otherwise correct constructor refuses the wrong stock seed");

    ScalarFixture split;
    split.SetSplitLimit();
    const auto limit = split.stores[1];
    expect(split.Prove(split.stores), "the 4090 limit constructor computes its named key from both operands");
    for (const auto offset : {54U, 50U, 48U, 46U, 42U, 41U, 40U, 39U, 28U, 27U, 23U, 19U}) {
        split.bytes[limit - offset] ^= 1;
        expect(!split.Prove(split.stores), "a changed split-key argument, object call or vtable refuses");
        split.bytes[limit - offset] ^= 1;
    }
    split.bytes[0x402] ^= 1;
    expect(!split.Prove(split.stores), "a changed subtraction source refuses");
    split.bytes[limit - 46] ^= 1;
    expect(!split.Prove(split.stores), "compensating changes to the two key inputs refuse");
    split.SetSplitLimit();
    split.Rip(limit - 39, 0x620);
    split.Write(0x620, uint32_t{0x5641D69B});
    expect(!split.Prove(split.stores), "an identical constant outside the verified image code refuses");
    split.Rip(limit - 39, 0x6FE);
    expect(!split.Prove(split.stores), "a truncated subtraction operand refuses");

    std::array<uint8_t, 40> bytes{
        0xC4,0xC1,0x72,0x58,0x84,0x0E,0x30,0x0B,0,0,
        0xC4,0xC1,0x7A,0x11,0x84,0x0E,0x30,0x0B,0,0,
        0xC5,0xF2,0x58,0x84,0x0F,0x38,0x0B,0,0,
        0xC5,0xFA,0x11,0x84,0x0F,0x38,0x0B,0,0,
    };
    const native::Image image{bytes.data(), bytes.size(), {{0, bytes.size()}}, {}, {{0, bytes.size()}}};
    expect(saf_core::ProveClockOperands(image, 0, 10, 0, 0xB30), "Reel uses the published fade-clock displacement");
    expect(saf_core::ProveClockOperands(image, 20, 29, 1, 0xB38),
           "Propell accepts a changed displacement witnessed by both native instructions");
    expect(!saf_core::ProveClockOperands(image, 20, 29, 1, 0xB30),
           "a stale published displacement cannot authorize a clock callback");
    bytes[34] = 0x3C;
    expect(!saf_core::ProveClockOperands(image, 20, 29, 1, 0xB38),
           "proven elapsed load cannot authorize a store to a different field");
    return failures ? 1 : 0;
}
