// WacOSGancho.dll / WacOSGancho32.dll: a DLL que o Windows põe nos apps pelo gancho (SetWindowsHookEx). Só carrega a
// WacOSWindow.dll da versão atual (caminho no mapa do Shell, ver src\comum\gancho_mapa.h) e passa as mensagens para ela.
// Fica igual entre as versões do WacOS: ocupa UM lugar na tabela de DLLs de gancho do Windows, para sempre, e trocar
// a WacOSWindow.dll não gasta lugar nenhum (LoadLibrary). NÃO MUDE ESTE ARQUIVO À TOA: cada binário diferente da
// carregadora ocupa outro lugar (o Shell nomeia a cópia pelo conteúdo, e a compilação é determinística, /Brepro).
// Compilada SEM a CRT (build.cmd: /GS- /NODEFAULTLIB /ENTRY:DllMain): só funções do kernel32 e do user32 aqui. Com a
// CRT estática e sem informação de versão, antivírus a marcavam como cavalo de Troia (falso positivo, 24/11/2026).
#include <windows.h>
#include "../comum/gancho_mapa.h"

#ifndef _WIN64
#pragma comment(linker, "/EXPORT:GetMsgProc=_GetMsgProc@12")
#endif

namespace {
GanchoMapa* volatile g_mapa;
LONG g_gen;                 // o gen do mapa que já foi aplicado
HOOKPROC volatile g_proc;   // GetMsgProc da WacOSWindow.dll atual
SRWLOCK g_trava = SRWLOCK_INIT;
wchar_t g_dir[520];
DWORD g_dirLen;

wchar_t FoldAscii(wchar_t c) { return (c >= L'A' && c <= L'Z') ? (wchar_t)(c + 32) : c; }

// Security hardening: only allow loading WacOSWindow*.dll from the exact directory of this loader DLL (no traversal/UNC).
bool PathAllowed(const wchar_t* p) {
    if (!g_dirLen || !p || !p[0]) return false;
    for (DWORD i = 0; i < g_dirLen; i++) {
        if (!p[i] || FoldAscii(p[i]) != FoldAscii(g_dir[i])) return false;
    }
    const wchar_t* leaf = p + g_dirLen;
    static const wchar_t kPrefix[] = L"wacoswindow";
    for (DWORD i = 0; kPrefix[i]; i++) {
        if (!leaf[i] || FoldAscii(leaf[i]) != kPrefix[i]) return false;
    }
    DWORD len = 0;
    for (; leaf[len]; len++) {
        wchar_t c = leaf[len];
        if (c == L'\\' || c == L'/' || c == L':') return false;
        if (c == L'.' && leaf[len + 1] == L'.') return false;
        if (len >= 260) return false;
    }
    if (len < 15) return false;
    return FoldAscii(leaf[len - 4]) == L'.' && FoldAscii(leaf[len - 3]) == L'd' &&
           FoldAscii(leaf[len - 2]) == L'l' && FoldAscii(leaf[len - 1]) == L'l';
}

GanchoMapa* Mapa() {
    if (g_mapa) return g_mapa;
    HANDLE h = OpenFileMappingW(FILE_MAP_READ, FALSE, GANCHO_MAPA);
    if (!h) return nullptr;
    void* v = MapViewOfFile(h, FILE_MAP_READ, 0, 0, sizeof(GanchoMapa));
    CloseHandle(h);  // a vista mantém o mapa vivo
    if (!v) return nullptr;
    if (((GanchoMapa*)v)->tamanho != sizeof(GanchoMapa)) { UnmapViewOfFile(v); return nullptr; }
    if (InterlockedCompareExchangePointer((PVOID volatile*)&g_mapa, v, nullptr) != nullptr) UnmapViewOfFile(v);
    return g_mapa;
}

void Atualiza(GanchoMapa* m) {
    AcquireSRWLockExclusive(&g_trava);
    LONG gen = m->gen;
    if (gen != g_gen) {
        wchar_t p[520];
#ifdef _WIN64
        lstrcpynW(p, m->real64, 520);
#else
        lstrcpynW(p, m->real32, 520);
#endif
        // a WacOSWindow.dll recusa carregar dentro de jogos (DllMain FALSE): aí não há proc e o gancho só passa adiante
        HMODULE dll = PathAllowed(p) ? LoadLibraryW(p) : nullptr;
        g_proc = dll ? (HOOKPROC)GetProcAddress(dll, "GetMsgProc") : nullptr;
        g_gen = gen;
    }
    ReleaseSRWLockExclusive(&g_trava);
}
}  // namespace

extern "C" __declspec(dllexport) LRESULT CALLBACK GetMsgProc(int code, WPARAM w, LPARAM l) {
    if (GanchoMapa* m = Mapa()) {
        if (m->gen != g_gen) Atualiza(m);
        if (HOOKPROC p = g_proc) return p(code, w, l);  // ela mesma chama o próximo gancho
    }
    return CallNextHookEx(nullptr, code, w, l);
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        DWORD n = GetModuleFileNameW(h, g_dir, 520);
        if (n > 0 && n < 520) {
            while (n > 0 && g_dir[n - 1] != L'\\') n--;
            g_dir[n] = 0;
            g_dirLen = n;
        }
    }
    return TRUE;
}
