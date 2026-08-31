#include <Windows.h>
#include <iostream>
#include <cstdint>
#include "memory/engine.hpp"

namespace hk_memcpy
{
    typedef void* (__cdecl* memcpy_t)(void*, const void*, size_t);

    memcpy_t original = nullptr;
    BYTE* trampoline = nullptr;
    BYTE original_bytes[6] = { 0 };

    BYTE dwGetWorldTagMatrixCall_original_bytes[] = {
        0xE8, 0x91, 0x6A, 0xD2, 0xFF,
        0x83, 0xC4, 0x14,
        0x85, 0xC0,
        0x0F, 0x84, 0x69, 0x03, 0x00, 0x00
    };

    void* __cdecl hook(void* dst, const void* src, size_t size)
    {
        void* result = original(dst, src, size);

        DWORD src_start = (DWORD)src;
        DWORD src_end = src_start + (DWORD)size;

        if (src_start <= dwGetWorldTagMatrixCall && src_end > dwGetWorldTagMatrixCall)
        {
            DWORD offset = dwGetWorldTagMatrixCall - src_start;
            BYTE* patch_addr = (BYTE*)dst + offset;

            for (size_t i = 0; i < sizeof(dwGetWorldTagMatrixCall_original_bytes); i++)
            {
                patch_addr[i] = dwGetWorldTagMatrixCall_original_bytes[i];
            }

            std::cout << "[Integrity Check Fired] 0x007D5CAA\n"
                << "  Source: 0x" << std::hex << src_start << " - 0x" << src_end << std::dec << "\n"
                << "  Size: " << size << " bytes\n";
        }

        return result;
    }

    bool init()
    {
        for (int i = 0; i < 6; i++)
        {
            original_bytes[i] = ((BYTE*)0x12D98220)[i];
        }

        trampoline = (BYTE*)VirtualAlloc(nullptr, 11, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!trampoline)
            return false;

        for (int i = 0; i < 6; i++)
        {
            trampoline[i] = ((BYTE*)0x12D98220)[i];
        }

        trampoline[6] = 0xE9;
        *(DWORD*)&trampoline[7] = (DWORD)((0x12D98220 + 6) - ((uintptr_t)trampoline + 6 + 5));

        original = (memcpy_t)trampoline;

        DWORD old_protect;
        if (!VirtualProtect((void*)0x12D98220, 6, PAGE_EXECUTE_READWRITE, &old_protect))
            return false;

        BYTE* patch = (BYTE*)0x12D98220;
        patch[0] = 0xE9;
        *(DWORD*)&patch[1] = (DWORD)((uintptr_t)&hook - (0x12D98220 + 5));
        patch[5] = 0x90;

        VirtualProtect((void*)0x12D98220, 6, old_protect, &old_protect);
        FlushInstructionCache(GetCurrentProcess(), (void*)0x12D98220, 6);

        return true;
    }

    void uninit()
    {
        if (!original)
            return;

        DWORD old_protect;
        if (VirtualProtect((void*)0x12D98220, 6, PAGE_EXECUTE_READWRITE, &old_protect))
        {
            for (int i = 0; i < 6; i++)
            {
                ((BYTE*)0x12D98220)[i] = original_bytes[i];
            }
            VirtualProtect((void*)0x12D98220, 6, old_protect, &old_protect);
            FlushInstructionCache(GetCurrentProcess(), (void*)0x12D98220, 6);
        }

        if (trampoline)
        {
            VirtualFree(trampoline, 0, MEM_RELEASE);
            trampoline = nullptr;
        }

        original = nullptr;
    }
}
