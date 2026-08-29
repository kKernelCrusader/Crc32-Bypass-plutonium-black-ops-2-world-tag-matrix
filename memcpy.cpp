#include "memcpy.hpp"
#include <Windows.h>
#include <iostream>
#include "memory/engine.hpp"

namespace hk_memcpy
{
    typedef void* (__cdecl* memcpy_t)(void* dst, const void* src, size_t size);

    memcpy_t original = nullptr;
    BYTE trampoline[64] = { 0 };
    BYTE memcpy_original_bytes[5] = { 0 };

    void* __cdecl hook(void* dst, const void* src, size_t size)
    {
        DWORD src_start = (DWORD)src;
        DWORD src_end = src_start + size;

        if (src_start <= dwGetWorldTagMatrixCall && src_end > dwGetWorldTagMatrixCall)
        {
            std::cout << "[Integrity Check Fired] 0x007D5CAA" << std::endl;
            std::cout << "  Source: 0x" << std::hex << src_start << " - 0x" << src_end << std::dec << std::endl;
            std::cout << "  Size: " << size << " bytes" << std::endl;
        }

        return original(dst, src, size);
    }

    bool init()
    {
        BYTE* src_bytes = (BYTE*)0x12D90AF0;
        DWORD base = (DWORD)0x12D90AF0;

        DWORD old_protect;
        VirtualProtect((LPVOID)trampoline, sizeof(trampoline), PAGE_EXECUTE_READWRITE, &old_protect);

        for (int i = 0; i < 5; i++)
        {
            memcpy_original_bytes[i] = src_bytes[i];
        }

        BYTE* tramp = trampoline;
        for (int i = 0; i < 6; i++)
        {
            tramp[i] = src_bytes[i];
        }
        tramp += 6;

        BYTE jmp[] = { 0xE9, 0x00, 0x00, 0x00, 0x00 };
        for (int i = 0; i < 5; i++)
        {
            tramp[i] = jmp[i];
        }
        *(DWORD*)(tramp + 1) = base + 6 - (DWORD)(tramp + 5);
        tramp += 5;

        original = (memcpy_t)(BYTE*)trampoline;
        FlushInstructionCache(GetCurrentProcess(), (LPCVOID)trampoline, (SIZE_T)(tramp - trampoline));

        DWORD old;
        VirtualProtect((LPVOID)0x12D90AF0, 5, PAGE_EXECUTE_READWRITE, &old);

        BYTE hook_jmp[] = { 0xE9, 0x00, 0x00, 0x00, 0x00 };
        for (int i = 0; i < 5; i++)
        {
            src_bytes[i] = hook_jmp[i];
        }
        *(DWORD*)(base + 1) = (DWORD)hook - base - 5;

        VirtualProtect((LPVOID)0x12D90AF0, 5, old, &old);
        FlushInstructionCache(GetCurrentProcess(), (LPCVOID)0x12D90AF0, 5);

        return true;
    }

    void uninit()
    {
        if (original)
        {
            BYTE* dst_bytes = (BYTE*)0x12D90AF0;

            DWORD old;
            VirtualProtect((LPVOID)0x12D90AF0, 5, PAGE_EXECUTE_READWRITE, &old);

            for (int i = 0; i < 5; i++)
            {
                dst_bytes[i] = memcpy_original_bytes[i];
            }

            VirtualProtect((LPVOID)0x12D90AF0, 5, old, &old);
            FlushInstructionCache(GetCurrentProcess(), (LPCVOID)0x12D90AF0, 5);

            original = nullptr;
        }
    }
}
