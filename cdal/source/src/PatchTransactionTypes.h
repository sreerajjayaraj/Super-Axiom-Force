#pragma once
#include <Windows.h>
#include <climits>
#include <cstdint>
#include <cstring>
#include <type_traits>

namespace quiesced_patch {
struct Check{const uint8_t*address=nullptr;const uint8_t*expected=nullptr;size_t size=0;};
struct Patch{uint8_t*address=nullptr;size_t size=0;uint8_t before[16]{},after[16]{};};
enum class Stage:uint8_t{None,Arguments,Resolver,BufferLimit,Snapshot,Enumeration,OpenThread,ThreadIdentity,Suspend,Context,BusyInstruction,NativeQuery,ThreadSet,NativeLayout,ExpectedBytes,ContractBytes,Protect,Flush,Restore};
inline const char* StageName(Stage s){
 switch(s){case Stage::None:return "none";case Stage::Arguments:return "arguments";case Stage::Resolver:return "query-resolver";case Stage::BufferLimit:return "query-buffer-limit";case Stage::Snapshot:return "thread-snapshot";case Stage::Enumeration:return "thread-enumeration";case Stage::OpenThread:return "thread-open";case Stage::ThreadIdentity:return "thread-owner";case Stage::Suspend:return "thread-suspend";case Stage::Context:return "thread-context";case Stage::BusyInstruction:return "instruction-busy";case Stage::NativeQuery:return "thread-query";case Stage::ThreadSet:return "thread-set-changed";case Stage::NativeLayout:return "thread-query-layout";case Stage::ExpectedBytes:return "expected-bytes";case Stage::ContractBytes:return "native-contract";case Stage::Protect:return "write-protect";case Stage::Flush:return "instruction-cache";case Stage::Restore:return "restore-protect";}
 return "unknown";
}
struct Report{
 Stage stage=Stage::None;DWORD error=0;LONG status=0;unsigned patch=UINT_MAX;DWORD thread=0;unsigned attempts=0,resumeFailures=0;DWORD resumeError=0,rollbackError=0;
 bool success=false,unchanged=true,protectionsRestored=true,rollbackOk=true,allResumed=false;
 void Fail(Stage where,DWORD code=0,LONG native=0,unsigned site=UINT_MAX,DWORD id=0){stage=where;error=code;status=native;patch=site;thread=id;}
};
static_assert(std::is_trivially_copyable<Report>::value&&std::is_standard_layout<Report>::value,"Frozen transaction diagnostics must remain plain bounded fields");
inline bool Recoverable(const Report&r){
 if(r.success||!r.unchanged||!r.protectionsRestored||!r.rollbackOk||!r.allResumed)return false;
 switch(r.stage){case Stage::Snapshot:case Stage::Enumeration:case Stage::OpenThread:case Stage::Suspend:case Stage::Context:case Stage::BusyInstruction:case Stage::NativeQuery:case Stage::ThreadSet:case Stage::Protect:case Stage::Flush:case Stage::Restore:return true;default:return false;}
}
inline bool SameBytes(const uint8_t* address, const uint8_t* expected, size_t size) noexcept {
 MEMORY_BASIC_INFORMATION region{};
 constexpr DWORD readable = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
     PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
 if(!VirtualQuery(address,&region,sizeof(region)) || region.State!=MEM_COMMIT ||
     !(region.Protect&readable) || (region.Protect&(PAGE_GUARD|PAGE_NOACCESS)))return false;
 const auto offset=reinterpret_cast<uintptr_t>(address)-reinterpret_cast<uintptr_t>(region.BaseAddress);
 if(offset>=region.RegionSize||size>region.RegionSize-offset)return false;
 __try{return std::memcmp(address,expected,size)==0;}
 __except(GetExceptionCode()==EXCEPTION_ACCESS_VIOLATION||GetExceptionCode()==EXCEPTION_IN_PAGE_ERROR?
     EXCEPTION_EXECUTE_HANDLER:EXCEPTION_CONTINUE_SEARCH){return false;}
}
}
