#pragma once

#include <windows.h>

#include <string>

// Sends one request to \\.\pipe\BloxAgent.<pid> and reads one framed response.
// Retries CreateFile for up to 5000 ms, as the protocol requires.
bool PipeRequest(DWORD pid, const std::string& request, std::string& response, std::string& err);
