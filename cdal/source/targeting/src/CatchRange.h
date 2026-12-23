#pragma once
#include <array>
#include <cstdint>
#include <cstring>
#include <limits>

#include "TargetingRoles.h"
#include "contracts/QuiescedPatch.h"
#include "../../src/CdalPatchWriter.h"

namespace axiom {
class CatchRange {
    using Bytes=std::array<uint8_t,8>;
    using Role=native::Role;
    using ReadFn=bool(*)(void*,uintptr_t,void*,size_t);
    struct Input {
        uintptr_t address=0;
        Bytes native{};
    };
    // Case 5 verification, the query endpoint and both pull-distance clamps.
    inline static constexpr std::array kInputs{
        Role::CatchRangeCase5,Role::CatchRangeQuery,Role::CatchRangeClampA,Role::CatchRangeClampB,
    };
    inline static constexpr std::array kChecks{
        Role::VerifyDistance,Role::QueryEndpoint,Role::PullClampA,Role::PullClampB,
    };
    std::array<Input,kInputs.size()> inputs_{};
    std::array<quiesced_patch::Check,kChecks.size()> resolvedChecks_{};
    bool configured_=false;
    std::array<Bytes,kInputs.size()> owned_{};
    uintptr_t support_=0;
    bool fault_=false;

    static bool Redirect(uintptr_t address,uintptr_t scalar,const Bytes& original,Bytes& result) {
        const auto offset=static_cast<int64_t>(scalar)-static_cast<int64_t>(address+original.size());
        if (offset<(std::numeric_limits<int32_t>::min)() ||
            offset>(std::numeric_limits<int32_t>::max)()) return false;
        const auto displacement=static_cast<int32_t>(offset);
        result=original;
        std::memcpy(result.data()+4,&displacement,sizeof(displacement));
        return true;
    }

    static quiesced_patch::Patch Change(uintptr_t address,const Bytes& from,const Bytes& to) {
        quiesced_patch::Patch patch{};
        patch.address=reinterpret_cast<uint8_t*>(address);
        patch.size=from.size();
        std::memcpy(patch.before,from.data(),from.size());
        std::memcpy(patch.after,to.data(),to.size());
        return patch;
    }

    bool OwnedBytes(ReadFn read) const {
        for (size_t i=0;i<inputs_.size();++i) {
            Bytes current{};
            if (!read(nullptr,inputs_[i].address,current.data(),current.size()) || current!=owned_[i])
                return false;
        }
        return true;
    }

public:
    bool Configure(const native::Roles& roles) {
        if (configured_) return true;
        for (size_t i=0;i<kInputs.size();++i) {
            auto& input=inputs_[i];
            input.address=roles.Address(kInputs[i]);
            const auto bytes=roles.Witness(kInputs[i]);
            if (!input.address || bytes.size()<input.native.size()) return false;
            std::memcpy(input.native.data(),bytes.data(),input.native.size());
        }
        for (size_t i=0;i<kChecks.size();++i) {
            const auto address=roles.Address(kChecks[i]);
            const auto bytes=roles.Witness(kChecks[i]);
            if (!address || bytes.empty()) return false;
            resolvedChecks_[i]={reinterpret_cast<const uint8_t*>(address),bytes.data(),bytes.size()};
        }
        configured_=true;
        return true;
    }

    bool Faulted() const { return fault_; }

    bool Restore(ReadFn read) {
        if (!support_) return true;
        std::array<quiesced_patch::Patch,kInputs.size()> patches{};
        size_t count=0;
        for (size_t i=0;i<kInputs.size();++i) {
            const auto at=inputs_[i].address;
            Bytes current{};
            if (!read(nullptr,at,current.data(),current.size())) return false;
            if (current==owned_[i])
                patches[count++]=Change(at,owned_[i],inputs_[i].native);
        }
        if (count && !saf_cdal::WriteCodeTransaction(patches.data(),count)) return false;
        support_=0;
        return true;
    }

    bool Update(uintptr_t support,ReadFn read) {
        if (!support) return Restore(read);
        if (fault_ || !configured_) return false;
        if (support_) {
            if (support_==support && OwnedBytes(read)) return true;
            fault_=true;
            return false;
        }
        std::array<quiesced_patch::Patch,kInputs.size()> patches{};
        for (size_t i=0;i<kInputs.size();++i) {
            const auto at=inputs_[i].address;
            if (!Redirect(at,support+0x1000,inputs_[i].native,owned_[i])) {
                fault_=true;
                return false;
            }
            patches[i]=Change(at,inputs_[i].native,owned_[i]);
        }
        quiesced_patch::Report report{};
        if (!saf_cdal::WriteCodeTransaction(patches.data(),patches.size(),&report,resolvedChecks_.data(),resolvedChecks_.size())) {
            if (!report.unchanged) support_=support;
            fault_=!quiesced_patch::Recoverable(report);
            return false;
        }
        support_=support;
        return true;
    }
};
}
