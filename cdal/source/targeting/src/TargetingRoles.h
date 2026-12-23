#pragma once

#include "../../src/CdalBinding.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <span>
#include <utility>
#include <vector>

#include "TargetingRoleContracts.h"

namespace axiom::native {

#include "Targeting3999Contracts.h"

struct CatchLayout {
    uint32_t phase=0, stateStride=0, attachmentStride=0, attachmentKind=0, attachmentDistance=0;
    uint32_t waypoints=0, controlContext=0, contextToken=0, actorToken=0, localFlag=0, allocatorTls=0;
};

class Roles {
    struct Section { uint32_t begin, end; SectionKind kind; };
    struct RuntimeRow { uint32_t begin, end, unwind; };
    static constexpr auto kCount = static_cast<size_t>(Role::Count);

    struct Profile {
        std::span<const OwnerWitness> owners;
        std::span<const SiteWitness> sites;
        bool requireComponentRtti;
        bool sharedGrowRelay=false;
    };
    static constexpr Profile kProfiles[]{
        {{}, {}, true}, // Base witnesses with the component complete-object locator.
        {kCurrentOwnerWitnesses, kCurrentSiteWitnesses, false}, // RTTI-stripped layout.
        {k4014OwnerWitnesses, kCurrentSiteWitnesses, false},
        {k4090OwnerWitnesses, kCurrentSiteWitnesses, false, true},
    };

    uintptr_t base_=0;
    size_t imageSize_=0;
    uint32_t exceptionTable_=0, exceptionCount_=0;
    std::vector<Section> sections_;
    std::array<uint32_t,kCount> addresses_{};
    std::array<std::vector<uint8_t>,kCount> witnesses_{};
    Role failedRole_=Role::None;
    bool ready_=false;
    bool requireComponentRtti_=false;
    bool sharedGrowRelay_=false;
    uintptr_t pointerBase_=0;
    uint32_t queryFilter_=0;
    CatchLayout layout_{};

    struct Member {
        uint32_t CatchLayout::*field;
        uint32_t id;
        Role witness;
        uint32_t operand;
        bool byte=false;
    };
    static constexpr Member kMembers[]{
        {&CatchLayout::phase, ids::ClientRemoteCatchActorComponent::IndexedCatchPhase, Role::SurfaceCommitStage, 3},
        {&CatchLayout::stateStride, ids::ClientRemoteCatchActorComponent::IndexedCatchStateStride, Role::WaypointDisplayOwner, 18},
        {&CatchLayout::attachmentStride, ids::ClientRemoteCatchActorComponent::AttachmentStride, Role::SurfaceAttachmentStride, 3},
        {&CatchLayout::attachmentKind, ids::ClientRemoteCatchActorComponent::AttachmentKind, Role::SurfaceCommitKind, 11},
        {&CatchLayout::attachmentDistance, ids::ClientRemoteCatchActorComponent::AttachmentDistance, Role::SurfaceCommitDistance, 5},
        {&CatchLayout::waypoints, ids::ClientRemoteCatchActorComponent::WaypointCount, Role::WaypointDisplayLookup, 3},
        {&CatchLayout::controlContext, ids::ClientRoot::ControlContext, Role::CatchControl, 36, true},
        {&CatchLayout::contextToken, ids::ClientControlContext::ControlToken, Role::CatchControl, 47, true},
        {&CatchLayout::actorToken, ids::Actor::ControlToken, Role::CatchControl, 40},
        {&CatchLayout::localFlag, ids::Actor::LocalControlFlag, Role::CatchControl, 56},
        {&CatchLayout::allocatorTls, ids::Memory::TlsSharedHeapFlag, Role::SurfaceQueryFreeTls, 7},
    };

    static size_t Index(Role role) { return static_cast<size_t>(role); }
    uint32_t Resolve(Role role) const { return addresses_[Index(role)]; }

    bool Range(uint32_t rva, size_t size) const {
        return size && rva<imageSize_ && size<=imageSize_-rva;
    }

    bool Read(uint32_t rva, void* output, size_t size) const {
        SIZE_T copied=0;
        return Range(rva,size) && ReadProcessMemory(GetCurrentProcess(),
            reinterpret_cast<const void*>(base_+rva),output,size,&copied) && copied==size;
    }

    template<class T> bool Read(uint32_t rva,T& output) const {
        return Read(rva,&output,sizeof(output));
    }

    SectionKind Kind(uint32_t rva, size_t size=1) const {
        if (!rva && size==1) return SectionKind::Headers;
        if (!Range(rva,size)) return SectionKind::Unknown;
        for (const auto& section:sections_) {
            if (rva>=section.begin && rva<section.end && size<=section.end-rva)
                return section.kind;
        }
        return SectionKind::Unknown;
    }

    bool OwnedRegion(uint32_t rva,size_t size,SectionKind kind) const {
        if (Kind(rva,size)!=kind) return false;
        const auto address=base_+rva;
        MEMORY_BASIC_INFORMATION page{};
        if (!VirtualQuery(reinterpret_cast<const void*>(address),&page,sizeof(page)) ||
            page.Type!=MEM_IMAGE || page.State!=MEM_COMMIT ||
            page.AllocationBase!=reinterpret_cast<void*>(base_) ||
            (page.Protect&(PAGE_GUARD|PAGE_NOACCESS))) return false;
        const auto offset=address-reinterpret_cast<uintptr_t>(page.BaseAddress);
        if (offset>=page.RegionSize || size>page.RegionSize-offset) return false;
        if (kind==SectionKind::Code)
            return page.Protect==PAGE_EXECUTE_READ || page.Protect==PAGE_EXECUTE_WRITECOPY;
        if (kind==SectionKind::Writable)
            return page.Protect==PAGE_READWRITE || page.Protect==PAGE_WRITECOPY;
        return page.Protect==PAGE_READONLY || page.Protect==PAGE_WRITECOPY;
    }

    bool LoadLayout() {
        IMAGE_DOS_HEADER dos{};
        IMAGE_NT_HEADERS64 nt{};
        if (!Read(0,dos) || dos.e_magic!=IMAGE_DOS_SIGNATURE ||
            dos.e_lfanew<static_cast<LONG>(sizeof(dos)) || dos.e_lfanew>0x1000 ||
            !Read(dos.e_lfanew,nt) || nt.Signature!=IMAGE_NT_SIGNATURE ||
            nt.FileHeader.Machine!=IMAGE_FILE_MACHINE_AMD64 ||
            nt.FileHeader.SizeOfOptionalHeader!=sizeof(nt.OptionalHeader) ||
            nt.OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
            !nt.FileHeader.NumberOfSections || nt.FileHeader.NumberOfSections>96 ||
            nt.OptionalHeader.NumberOfRvaAndSizes<=IMAGE_DIRECTORY_ENTRY_EXCEPTION)
            return false;
        const auto first=static_cast<uint32_t>(dos.e_lfanew)+sizeof(nt);
        for (unsigned i=0;i<nt.FileHeader.NumberOfSections;++i) {
            IMAGE_SECTION_HEADER section{};
            if (!Read(static_cast<uint32_t>(first+i*sizeof(section)),section)) return false;
            if (!section.Misc.VirtualSize) continue;
            if (!Range(section.VirtualAddress,section.Misc.VirtualSize)) return false;
            const auto flags=section.Characteristics;
            const auto kind=(flags&IMAGE_SCN_MEM_EXECUTE)?SectionKind::Code:
                            (flags&IMAGE_SCN_MEM_WRITE)?SectionKind::Writable:SectionKind::ReadOnly;
            const Section span{section.VirtualAddress,section.VirtualAddress+section.Misc.VirtualSize,kind};
            for (const auto& other:sections_)
                if (span.begin<other.end && other.begin<span.end) return false;
            sections_.push_back(span);
        }
        const auto& directory=nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (!directory.Size || directory.Size%sizeof(RuntimeRow) ||
            !OwnedRegion(directory.VirtualAddress,directory.Size,SectionKind::ReadOnly)) return false;
        exceptionTable_=directory.VirtualAddress;
        exceptionCount_=directory.Size/sizeof(RuntimeRow);
        return true;
    }

    bool Bind(Role role,uint32_t rva) {
        auto& bound=addresses_[Index(role)];
        if (!rva || !Range(rva,1)) return false;
        if (bound) return bound==rva;
        bound=rva;
        return true;
    }

    static bool LookupExact(uint32_t id,cdal_kind kind,cdal_entry_info& entry) {
        // Adapters are eligible for selected hooks, but never for native byte witnesses or member reads.
        entry={};
        entry.struct_size=sizeof(entry);
        return cdal_build_supports(id,0) && cdal_lookup(id,&entry)==CDAL_OK && entry.ok &&
               entry.kind==kind && (entry.status==CDAL_STATUS_RESOLVED || entry.status==CDAL_STATUS_VERIFIED);
    }

    bool BindAddresses() {
        for (const auto& entry:kAddressRoles) {
            failedRole_=entry.role;
            const auto address=saf_cdal::ExactAddress(entry.id);
            if (address<=base_ || address-base_>=imageSize_) return false;
            const auto rva=static_cast<uint32_t>(address-base_);
            if (!OwnedRegion(rva,1,entry.kind) || !Bind(entry.role,rva)) return false;
        }
        for (const auto& site:kPublishedSites) {
            failedRole_=site.role;
            cdal_entry_info entry{};
            if (!LookupExact(site.id,CDAL_KIND_CODE,entry) || entry.address<=base_ ||
                entry.address-base_>=imageSize_) return false;
            const auto rva=static_cast<uint32_t>(entry.address-base_);
            if (!OwnedRegion(rva,1,SectionKind::Code) || !Bind(site.role,rva)) return false;
        }
        return true;
    }

    bool OwnerOf(uint32_t rva, RuntimeRow& owner) const {
        // PE exception records are sorted by start address. Check the record
        // containing the resolved anchor without walking unrelated functions.
        uint32_t first=0, last=exceptionCount_;
        while (first<last) {
            const auto middle=first+(last-first)/2;
            RuntimeRow row{};
            if (!Read(exceptionTable_+middle*sizeof(row),row)) return false;
            if (rva<row.begin) last=middle;
            else first=middle+1;
        }
        return first && Read(exceptionTable_+(first-1)*sizeof(owner),owner) &&
               owner.begin<=rva && rva<owner.end;
    }

    static bool Matches(std::span<const uint8_t> actual,std::span<const uint8_t> expected,
                        std::span<const uint8_t> mask) {
        if (mask.empty()) return std::equal(actual.begin(),actual.end(),expected.begin());
        for (size_t i=0;i<actual.size();++i)
            if ((actual[i]^expected[i])&mask[i]) return false;
        return true;
    }

    bool VerifyOwners(const Profile& profile) {
        for (const auto& baseline:kOwnerWitnesses) {
            const auto replacement=std::ranges::find(profile.owners,baseline.anchor,&OwnerWitness::anchor);
            const auto& owner=replacement!=profile.owners.end() ? *replacement : baseline;
            if (!VerifyOwner(owner)) return false;
        }
        return true;
    }

    bool VerifyOwner(const OwnerWitness& witness) {
        failedRole_=witness.anchor;
        const auto anchor=Resolve(witness.anchor);
        RuntimeRow row{};
        if (!anchor || !OwnerOf(anchor,row) || anchor-row.begin!=witness.anchorOffset ||
            row.end-row.begin!=witness.length ||
            !OwnedRegion(row.begin,witness.length,SectionKind::Code) ||
            !OwnedRegion(row.unwind,4,SectionKind::ReadOnly)) return false;
        if (!witness.bytes.empty()) {
            std::array<uint8_t,128> observed{};
            const auto length=witness.bytes.size();
            if (length>observed.size() || witness.checkOffset>witness.length ||
                length>witness.length-witness.checkOffset ||
                !Read(row.begin+witness.checkOffset,observed.data(),length) ||
                !Matches({observed.data(),length},witness.bytes,witness.mask)) return false;
        }
        for (const auto& relative:witness.roles) {
            failedRole_=relative.role;
            if (relative.offset>=witness.length || !Bind(relative.role,row.begin+relative.offset))
                return false;
        }
        return true;
    }

    bool OwnerContains(const RuntimeRow& owner,uint32_t site,size_t width) const {
        return owner.begin<=site && site<owner.end && width<=owner.end-site &&
               OwnedRegion(site,width,SectionKind::Code) && OwnedRegion(owner.unwind,4,SectionKind::ReadOnly);
    }

    bool SameOwnerSpan(uint32_t anchor,uint32_t site,size_t width) const {
        RuntimeRow expected{}, actual{};
        return OwnerOf(anchor,expected) && OwnerOf(site,actual) &&
               expected.begin==actual.begin && expected.end==actual.end && expected.unwind==actual.unwind &&
               OwnerContains(expected,site,width);
    }

    template<size_t N>
    bool CodeMatches(uint32_t site,const uint8_t (&expected)[N]) const {
        std::array<uint8_t,N> observed{};
        return OwnedRegion(site,N,SectionKind::Code) &&
               Read(site,observed.data(),N) && Matches(observed,expected,{});
    }

    template<size_t N,size_t P>
    uint32_t VerifyVptrAssignment(Role role,uint32_t table,const uint8_t (&entry)[P],
                                  const uint8_t (&bytes)[N],const uint8_t (&mask)[N]) const {
        const auto site=Resolve(role);
        RuntimeRow owner{};
        std::array<uint8_t,N> observed{};
        if (!OwnerOf(site,owner) || site-owner.begin<P ||
            !OwnerContains(owner,site,N) || !CodeMatches(owner.begin,entry) ||
            !Read(site,observed.data(),N) || !Matches(observed,bytes,mask)) return 0;

        int32_t displacement=0;
        std::memcpy(&displacement,observed.data()+3,sizeof(displacement));
        return static_cast<int64_t>(site)+7+displacement==table?owner.begin:0;
    }

    bool VerifyComponentVTable() const {
        const auto table=Resolve(Role::CatchComponentVTable);
        constexpr uint32_t entrySize=sizeof(uintptr_t);
        constexpr size_t bytes=47*entrySize;
        if (table%entrySize || !OwnedRegion(table,bytes,SectionKind::ReadOnly)) return false;
        for (unsigned slot=0; slot!=47; ++slot) {
            uintptr_t method=0;
            if (!Read(table+slot*entrySize,method) || method<pointerBase_ ||
                method-pointerBase_>=imageSize_ ||
                !OwnedRegion(static_cast<uint32_t>(method-pointerBase_),1,SectionKind::Code)) return false;
            Role expected=Role::Count;
            switch (slot) {
            case 33: expected=Role::CatchUpdate; break;
            case 40: expected=Role::TetherReleaseCaller; break;
            case 43: expected=Role::TetherRelease; break;
            case 46: expected=Role::CommitAnchor; break;
            }
            if (expected!=Role::Count && method!=pointerBase_+Resolve(expected)) return false;
        }
        // The constructor writes [rbx] and teardown writes [rcx]. Both
        // independent owners must load this primary vtable before the store.
        constexpr uint8_t ctorEntry[]{0x48,0x89,0x5C,0x24,0x10,0x48,0x89,0x6C,0x24,0x18,
                                      0x48,0x89,0x74,0x24,0x20};
        constexpr uint8_t dtorEntry[]{0x48,0x89,0x5C,0x24,0x10,0x48,0x89,0x74,0x24,0x18,
                                      0x48,0x89,0x4C,0x24,0x08,0x57};
        const auto ctor=VerifyVptrAssignment(Role::CatchComponentCtorVptr,table,ctorEntry,
                                             kComponentConstructionBytes,kComponentConstructionMask);
        const auto dtor=VerifyVptrAssignment(Role::CatchComponentDtorVptr,table,dtorEntry,
                                             kComponentTeardownBytes,kComponentTeardownMask);
        if (!ctor || !dtor || ctor==dtor) return false;
        if (!requireComponentRtti_) return true;

        uintptr_t locator=0;
        if (table<entrySize || !OwnedRegion(table-entrySize,entrySize,SectionKind::ReadOnly) ||
            !Read(table-entrySize,locator) || locator<pointerBase_ || locator-pointerBase_>=imageSize_)
            return false;
        const auto colRva=static_cast<uint32_t>(locator-pointerBase_);
        std::array<uint32_t,6> col{};
        if (!OwnedRegion(colRva,sizeof(col),SectionKind::ReadOnly) || !Read(colRva,col) ||
            col[0]!=1 || col[1] || col[2] || col[5]!=colRva ||
            !OwnedRegion(col[4],16,SectionKind::ReadOnly)) return false;
        constexpr char expected[]=".?AVClientRemoteCatchActorComponent@pa@@";
        char name[sizeof(expected)]{};
        return OwnedRegion(col[3],16+sizeof(name),SectionKind::Writable) &&
               Read(col[3]+16,name) && std::memcmp(name,expected,sizeof(name))==0;
    }

    uint32_t FollowRel32(uint32_t site,uint8_t expectedOpcode) const {
        uint8_t opcode=0;
        int32_t displacement=0;
        if (!OwnedRegion(site,5,SectionKind::Code) || !Read(site,opcode) || opcode!=expectedOpcode || !Read(site+1,displacement)) return 0;
        const auto target=static_cast<int64_t>(site)+5+displacement;
        if (target<=0 || target>=static_cast<int64_t>(imageSize_)) return 0;
        const auto rva=static_cast<uint32_t>(target);
        return OwnedRegion(rva,1,SectionKind::Code)?rva:0;
    }

    template<size_t Before,size_t After>
    uint32_t VerifyCall(Role role,const RuntimeRow& owner,const uint8_t (&arguments)[Before],
                        const uint8_t (&result)[After]) const {
        constexpr uint32_t callWidth=5;
        constexpr auto before=static_cast<uint32_t>(Before);
        const auto site=Resolve(role);
        if (site<before || !OwnerContains(owner,site-before,Before+callWidth+After) ||
            !CodeMatches(site-before,arguments) || !CodeMatches(site+callWidth,result)) return 0;
        return FollowRel32(site,0xE8);
    }

    bool VerifyNativeCalls() {
        // Both paths pass a stack result and consume the same result header.
        constexpr uint8_t spatialArgs[]{0x4C,0x8B,0x4D,0xF0,0x4C,0x8D,0x45,0x20,
                                        0x48,0x8D,0x54,0x24,0x70,0x48,0x8D,0x4D,0x78};
        constexpr uint8_t sweepArgs[]{0x4C,0x8B,0x4D,0xD0,0x4C,0x8D,0x45,0xD8,
                                      0x48,0x8D,0x55,0xE0,0x48,0x8D,0x4D,0x00};
        constexpr uint8_t bodyResult[]{0x44,0x0F,0xB6,0x30,0x44,0x8B,0x78,0x04};
        const auto spatial=Resolve(Role::Primary);
        const auto sweepCall=Resolve(Role::SweepCall);
        const auto body=Resolve(Role::BodyBackedWorldTargetOwner);
        RuntimeRow primary{}, sweep{}, bodyOwner{};
        failedRole_=Role::SpatialBodyLookup;
        if (!OwnerOf(spatial,primary) || primary.begin!=spatial ||
            !OwnerOf(body,bodyOwner) || bodyOwner.begin!=body || bodyOwner.begin==primary.begin ||
            !OwnerContains(bodyOwner,body,1) ||
            VerifyCall(Role::SpatialBodyLookup,primary,spatialArgs,bodyResult)!=body) return false;
        failedRole_=Role::SweepBodyLookup;
        if (!OwnerOf(sweepCall,sweep) || sweep.begin==primary.begin || sweep.begin==body ||
            VerifyCall(Role::SweepBodyLookup,sweep,sweepArgs,bodyResult)!=body ||
            !Bind(Role::SweepOwner,sweep.begin)) return false;

        // The slot 33 and frame paths pass different dispatch modes. Both
        // must reach the same owner, whose case 5 call consumes the range result.
        constexpr uint8_t updateArgs[]{0x41,0xB0,0x01,0x48,0x8D,0x94,0x24,0x90,0x00,0x00,0x00,
                                       0x48,0x8B,0xCE};
        constexpr uint8_t updateResult[]{0xEB,0x61};
        constexpr uint8_t frameArgs[]{0x4D,0x8B,0xC8,0x45,0x33,0xC0,0x48,0x8B,0xD7,0x48,0x8B,0xCE};
        constexpr uint8_t frameResult[]{0x48,0x8B,0xC7};
        constexpr uint8_t dispatcherEntry[]{0x48,0x8B,0xC4,0x48,0x89,0x58,0x08,0x4C,0x89,0x48,0x20,
                                            0x44,0x88,0x40,0x18,0x55};
        constexpr uint8_t caseArgs[]{0x48,0x8D,0x55,0x20,0x48,0x8B,0xCE,0xC5,0xF8,0x77};
        constexpr uint8_t caseResult[]{0x44,0x0F,0xB6,0xF0};
        const auto updateEntry=Resolve(Role::CatchUpdate);
        const auto frameEntry=Resolve(Role::ExternalResetOwner);
        const auto rangeOperand=Resolve(Role::CatchRangeCase5);
        RuntimeRow update{}, frame{}, dispatcher{}, range{};
        failedRole_=Role::UpdateDispatcherCall;
        if (!OwnerOf(updateEntry,update) || update.begin!=updateEntry) return false;
        const auto dispatch=VerifyCall(Role::UpdateDispatcherCall,update,updateArgs,updateResult);
        if (!dispatch || !OwnerOf(dispatch,dispatcher) || dispatcher.begin!=dispatch ||
            !CodeMatches(dispatch,dispatcherEntry)) return false;
        failedRole_=Role::FrameDispatcherCall;
        if (!OwnerOf(frameEntry,frame) || frame.begin!=frameEntry ||
            VerifyCall(Role::FrameDispatcherCall,frame,frameArgs,frameResult)!=dispatch) return false;
        failedRole_=Role::DispatchCase5Call;
        return OwnerOf(rangeOperand,range) && range.begin!=dispatch && OwnerContains(range,range.begin,1) &&
               VerifyCall(Role::DispatchCase5Call,dispatcher,caseArgs,caseResult)==range.begin;
    }

    bool VerifySharedGrowRelay() {
        if (!sharedGrowRelay_) return true;
        failedRole_=Role::HitArrayGrow;
        // The inline array and ResizeInner reach the same grow function.
        // Its capacity branch selects the second of two allocator calls.
        constexpr uint8_t entry[]{
            0x48,0x89,0x5C,0x24,0x08,0x48,0x89,0x6C,0x24,0x10,0x48,0x89,0x74,0x24,0x18,
            0x48,0x89,0x7C,0x24,0x20,0x41,0x56,0x48,0x83,0xEC,0x20,0x8B,0x41,0x0C,
            0x44,0x89,0xC6,0x44,0x89,0xCD,0x41,0xBE,0x0E,0x02,0x00,0x00,
        };
        constexpr uint8_t branch[]{0x75,0x65};
        const auto primary=Resolve(Role::Primary);
        const auto thunk=Resolve(Role::HitArrayGrowThunk);
        const auto grow=Resolve(Role::HitArrayGrow);
        const auto allocator=Resolve(Role::AllocatorTls);
        RuntimeRow row{};
        return SameOwnerSpan(primary,primary+0xD6E,5) &&
               FollowRel32(primary+0xD6E,0xE8)==thunk &&
               FollowRel32(Resolve(Role::RayGrowInlineArgument)+18,0xE8)==thunk &&
               FollowRel32(thunk,0xE9)==grow &&
               OwnerOf(grow,row) && row.begin==grow && row.end-grow==0x15A &&
               OwnerContains(row,grow,0x15A) && CodeMatches(grow,entry) &&
               CodeMatches(grow+0x42,branch) &&
               FollowRel32(grow+0x44,0xE8)==allocator && FollowRel32(grow+0xA9,0xE8)==allocator;
    }

    bool VerifyLinkedRoles() {
        failedRole_=Role::HitArrayGrowThunk;
        const auto thunk=FollowRel32(Resolve(Role::RayGrowInlineArgument)+18,0xE8);
        if (!Bind(Role::HitArrayGrowThunk,thunk) || FollowRel32(thunk,0xE9)!=Resolve(Role::HitArrayGrow))
            return false;
        if (!VerifySharedGrowRelay() || !VerifyNativeCalls()) return false;
        failedRole_=Role::CatchComponentVTable;
        return VerifyComponentVTable();
    }

    bool VerifySites(const Profile& profile) {
        for (const auto& baseline:kSiteWitnesses) {
            const auto replacement=std::ranges::find(profile.sites,baseline.role,&SiteWitness::role);
            const auto& site=replacement!=profile.sites.end() ? *replacement : baseline;
            failedRole_=site.role;
            const auto rva=Resolve(site.role);
            std::vector<uint8_t> actual(site.bytes.size());
            if (!OwnedRegion(rva,actual.size(),SectionKind::Code) ||
                !Read(rva,actual.data(),actual.size()) || !Matches(actual,site.bytes,site.mask)) return false;
            for (const auto& edge:site.edges) {
                int32_t displacement=0;
                if (edge.width==1) displacement=static_cast<int8_t>(actual[edge.field]);
                else std::memcpy(&displacement,actual.data()+edge.field,sizeof(displacement));
                const auto target=static_cast<int64_t>(rva)+edge.next+displacement;
                if (target<0 || target>=static_cast<int64_t>(imageSize_) ||
                    Kind(static_cast<uint32_t>(target))!=edge.kind ||
                    (edge.role!=Role::None && target!=Resolve(edge.role))) return false;
            }
            witnesses_[Index(site.role)]=std::move(actual);
        }
        return true;
    }

    bool VerifyPublishedSites() {
        for (const auto& site:kPublishedSites) {
            failedRole_=site.role;
            // Filter stores have their own bounded instruction witnesses below.
            if (site.role==Role::RayQueryFilterStore || site.role==Role::SweepQueryFilterStore) continue;
            const auto rva=Resolve(site.role);
            const auto& expected=witnesses_[Index(site.role)];
            std::array<uint8_t,128> observed{};
            if (expected.empty() || expected.size()>observed.size() ||
                !SameOwnerSpan(Resolve(site.ownerAnchor),rva,expected.size()) ||
                !Read(rva,observed.data(),expected.size()) ||
                !std::equal(expected.begin(),expected.end(),observed.begin())) return false;
        }
        return true;
    }

    bool ReadMember(const Member& member,uint32_t& value) {
        failedRole_=member.witness;
        const auto& witness=witnesses_[Index(member.witness)];
        const size_t width=member.byte?1:sizeof(value);
        if (member.operand>witness.size() || width>witness.size()-member.operand) return false;
        value=0;
        return Read(Resolve(member.witness)+member.operand,&value,width) &&
               std::memcmp(&value,witness.data()+member.operand,width)==0;
    }

    bool VerifyMembers() {
        for (const auto& member:kMembers) {
            uint32_t nativeOffset=0;
            cdal_entry_info entry{};
            if (!ReadMember(member,nativeOffset) || !LookupExact(member.id,CDAL_KIND_OFFSET,entry) ||
                !entry.value || entry.value!=nativeOffset) return false;
            layout_.*member.field=static_cast<uint32_t>(entry.value);
        }
        return true;
    }

    bool MembersCurrent() {
        for (const auto& member:kMembers) {
            uint32_t nativeOffset=0;
            if (!ReadMember(member,nativeOffset) || nativeOffset!=layout_.*member.field) return false;
        }
        return true;
    }

    template<size_t N>
    bool ReadQueryFilterStore(uint32_t site,uint32_t anchor,const uint8_t (&instruction)[N],
                              uint32_t& ordinal,size_t trailingBytes=0) const {
        return SameOwnerSpan(anchor,site,N+sizeof(ordinal)+trailingBytes) &&
               CodeMatches(site,instruction) && Read(site+N,ordinal);
    }

    uint32_t ReadQueryFilter() {
        // The descriptor's +8 dword is a collision-filter enum ordinal.
        constexpr uint32_t rayInitStoreOffset=0x2C;
        constexpr uint8_t rayStore[]{0xC7,0x85,0xF8,0x00,0x00,0x00}; // mov [rbp+0xF8], imm32
        constexpr uint8_t sweepStore[]{0xC7,0x45,0x68};              // mov [rbp+0x68], imm32
        constexpr uint8_t sweepNext[]{0xC6,0x85,0xF0,0x00,0x00,0x00,0x01,0xC5,0xC0,0x14,0xCE};
        uint32_t ray=0,sweep=0;
        failedRole_=Role::RayQueryFilterStore;
        const auto raySite=Resolve(Role::RayQueryFilterStore);
        if (raySite!=Resolve(Role::SurfaceQueryInit)+rayInitStoreOffset ||
            !ReadQueryFilterStore(raySite,Resolve(Role::Primary),rayStore,ray)) return 0;
        failedRole_=Role::SweepQueryFilterStore;
        const auto sweepSite=Resolve(Role::SweepQueryFilterStore);
        if (!ReadQueryFilterStore(sweepSite,Resolve(Role::SweepCall),sweepStore,sweep,sizeof(sweepNext)) ||
            !CodeMatches(sweepSite+sizeof(sweepStore)+sizeof(sweep),sweepNext)) return 0;
        return ray==sweep ? ray : 0;
    }

public:
    bool Initialize(uintptr_t base,size_t size,uintptr_t pointerBase) {
        if (ready_) return base==base_ && size==imageSize_;
        *this=Roles{};
        base_=base;
        imageSize_=size;
        pointerBase_=pointerBase?pointerBase:base;
        if (!cdal_build_matched() || !LoadLayout() || !BindAddresses()) return false;

        Roles selected;
        bool ownerMatched=false;
        for (const auto& profile:kProfiles) {
            // A failed profile must not leave its relative roles or witnesses in the next trial.
            Roles candidate=*this;
            candidate.requireComponentRtti_=profile.requireComponentRtti;
            candidate.sharedGrowRelay_=profile.sharedGrowRelay;
            if (!candidate.VerifyOwners(profile)) {
                if (!ownerMatched) failedRole_=candidate.failedRole_;
                continue;
            }
            ownerMatched=true;
            if (!candidate.VerifyLinkedRoles() || !candidate.VerifySites(profile) ||
                !candidate.VerifyPublishedSites() || !candidate.VerifyMembers() ||
                !(candidate.queryFilter_=candidate.ReadQueryFilter())) {
                failedRole_=candidate.failedRole_;
                continue;
            }
            if (selected.ready_) {
                failedRole_=Role::None;
                return false;
            }
            candidate.failedRole_=Role::None;
            candidate.ready_=true;
            selected=std::move(candidate);
        }
        if (!selected.ready_) return false;
        *this=std::move(selected);
        return true;
    }

    Role FailedRole() const { return failedRole_; }
    uint32_t QueryFilter() const { return ready_ ? queryFilter_ : 0; }
    const CatchLayout& Layout() const { return layout_; }
    bool NativeIdentityCurrent() {
        return ready_ && VerifySharedGrowRelay() && VerifyNativeCalls() && VerifyComponentVTable() && VerifyPublishedSites() &&
               MembersCurrent() && ReadQueryFilter()==queryFilter_;
    }

    uintptr_t Address(Role role) const {
        const auto rva=Resolve(role);
        return ready_ && rva ? base_+rva : 0;
    }

    std::span<const uint8_t> Witness(Role role) const {
        if (!ready_) return {};
        return witnesses_[Index(role)];
    }
};

}
