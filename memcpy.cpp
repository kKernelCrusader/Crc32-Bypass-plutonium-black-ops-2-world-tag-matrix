#include "memcpy.hpp"
#include <Windows.h>
#include <iostream>
#include "memory/engine.hpp"

namespace hk_memcpy
{
    memcpy_t original = nullptr;

    void* __cdecl hook(void* dst, const void* src, size_t size)
    {
        void* result = original(dst, src, size);

        DWORD src_start = (DWORD)src;
        DWORD src_end = src_start + size;

        if (src_start <= dwGetWorldTagMatrixCall && src_end > dwGetWorldTagMatrixCall)
        {
            DWORD offset = dwGetWorldTagMatrixCall - src_start;
            BYTE* patch_addr = (BYTE*)dst + offset;

            memcpy(patch_addr, dwGetWorldTagMatrixCall_original_bytes, sizeof(dwGetWorldTagMatrixCall_original_bytes));

            std::cout << "[Integrity Check Fired] 0x007D5CAA\n"
                << "  Source: 0x" << std::hex << src_start << " - 0x" << src_end << std::dec << "\n"
                << "  Size: " << size << " bytes\n";
        }

        if (src_start <= dwDeathMessagePrint && src_end > dwDeathMessagePrint)
        {
            DWORD offset = dwDeathMessagePrint - src_start;
            BYTE* patch_addr = (BYTE*)dst + offset;

            memcpy(patch_addr, dwDeathMessagePrint_original_bytes, sizeof(dwDeathMessagePrint_original_bytes));

            std::cout << "[Integrity Check Fired] 0x5DAB90\n"
                << "  Source: 0x" << std::hex << src_start << " - 0x" << src_end << std::dec << "\n"
                << "  Size: " << size << " bytes\n";
        }

        if (src_start <= dwWritePacket && src_end > dwWritePacket)
        {
            DWORD offset = dwWritePacket - src_start;
            BYTE* patch_addr = (BYTE*)dst + offset;

            memcpy(patch_addr, dwWritePacket_original_bytes, sizeof(dwWritePacket_original_bytes));

            std::cout << "[Integrity Check Fired] 0x4D8650\n"
                << "  Source: 0x" << std::hex << src_start << " - 0x" << src_end << std::dec << "\n"
                << "  Size: " << size << " bytes\n";
        }

        if (src_start <= dwPredictPlayerState && src_end > dwPredictPlayerState)
        {
            DWORD offset = dwPredictPlayerState - src_start;
            BYTE* patch_addr = (BYTE*)dst + offset;

            memcpy(patch_addr, dwPredictPlayerState_original_bytes, sizeof(dwPredictPlayerState_original_bytes));

            std::cout << "[Integrity Check Fired] dwPredictPlayerState\n"
                << "  Source: 0x" << std::hex << src_start << " - 0x" << src_end << std::dec << "\n"
                << "  Size: " << size << " bytes\n";
        }

        if (src_start <= dwCalcEntityLerpPositions && src_end > dwCalcEntityLerpPositions)
        {
            DWORD offset = dwCalcEntityLerpPositions - src_start;
            BYTE* patch_addr = (BYTE*)dst + offset;

            memcpy(patch_addr, dwCalcEntityLerpPositions_original_bytes, sizeof(dwCalcEntityLerpPositions_original_bytes));

            std::cout << "[Integrity Check Fired] dwCalcEntityLerpPositions\n"
                << "  Source: 0x" << std::hex << src_start << " - 0x" << src_end << std::dec << "\n"
                << "  Size: " << size << " bytes\n";
        }

        return result;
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
