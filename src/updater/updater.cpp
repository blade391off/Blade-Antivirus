#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "updater.h"
#include "database_public_key.h"

#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <map>
#include <sstream>
#include <string_view>
#include <unordered_set>

#pragma comment(lib, "winhttp.lib")

namespace
{
    // First-party signed hash database. Every downloaded file must be
    // accompanied by a valid detached RSA-2048/SHA-256 signature (<url>.sig)
    // matching the project's embedded public key.
    constexpr char DEFAULT_SOURCE[] =
        "https://github.com/blade391off/Blade-Antivirus/"
        "releases/download/database-latest/hashes.txt";

    // Check at most once an hour unless forced.
    constexpr long long UPDATE_INTERVAL_SECONDS = 60 * 60;
    constexpr std::size_t MAX_RESPONSE_SIZE = 64u * 1024u * 1024u;
    constexpr std::size_t MAX_HASH_ENTRIES = 2000000;
    constexpr int MAX_PARTS = 16;

    using Digest = std::array<std::uint8_t, 32>;

    struct DigestHash
    {
        std::size_t operator()(const Digest& d) const noexcept
        {
            std::size_t h = 0;
            std::memcpy(&h, d.data(), sizeof(h)); // SHA-256 output is uniform
            return h;
        }
    };

    std::string_view TrimView(std::string_view v)
    {
        const std::size_t first = v.find_first_not_of(" \t\r\n");

        if (first == std::string_view::npos)
            return {};

        const std::size_t last = v.find_last_not_of(" \t\r\n");
        return v.substr(first, last - first + 1);
    }

    int HexValue(char c)
    {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    bool ParseDigest(std::string_view hex, Digest& out)
    {
        if (hex.size() != 64)
            return false;

        for (std::size_t i = 0; i < 32; ++i)
        {
            const int hi = HexValue(hex[2 * i]);
            const int lo = HexValue(hex[2 * i + 1]);

            if (hi < 0 || lo < 0)
                return false;

            out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
        }

        return true;
    }

    void AppendDigest(std::string& out, const Digest& d)
    {
        static const char kDigits[] = "0123456789abcdef";

        for (std::uint8_t b : d)
        {
            out.push_back(kDigits[b >> 4]);
            out.push_back(kDigits[b & 0x0F]);
        }

        out.push_back('\n');
    }

    // Parses a downloaded list: one hash per line, '#' comments, BOM tolerated.
    void ParseHashes(std::string_view input, std::vector<Digest>& out)
    {
        if (input.size() >= 3
            && static_cast<unsigned char>(input[0]) == 0xEF
            && static_cast<unsigned char>(input[1]) == 0xBB
            && static_cast<unsigned char>(input[2]) == 0xBF)
        {
            input.remove_prefix(3);
        }

        while (!input.empty())
        {
            const std::size_t newline = input.find('\n');
            std::string_view line = TrimView(input.substr(0, newline));

            input = (newline == std::string_view::npos)
                ? std::string_view{}
                : input.substr(newline + 1);

            if (line.empty() || line[0] == '#')
                continue;

            const std::size_t ws = line.find_first_of(" \t,;");

            if (ws != std::string_view::npos)
                line = line.substr(0, ws);

            Digest d{};

            if (ParseDigest(line, d))
                out.push_back(d);
        }
    }

    std::string PartName(int index)
    {
        std::string name(2, 'a');
        name[0] = static_cast<char>('a' + index / 26);
        name[1] = static_cast<char>('a' + index % 26);
        return name;
    }

    // temp file -> flush to disk -> atomic replace
    bool AtomicWrite(
        const std::filesystem::path& destination,
        std::string_view content,
        std::string& error)
    {
        std::error_code ec;
        const std::filesystem::path parent = destination.parent_path();

        if (!parent.empty())
        {
            std::filesystem::create_directories(parent, ec);

            if (ec)
            {
                error = "Cannot create database directory: " + ec.message();
                return false;
            }
        }

        const std::wstring finalPath = destination.wstring();
        const std::wstring tempPath = finalPath + L".tmp";

        HANDLE file = CreateFileW(
            tempPath.c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            nullptr);

        if (file == INVALID_HANDLE_VALUE)
        {
            error = "Cannot create temporary file. Windows error: "
                + std::to_string(GetLastError());
            return false;
        }

        bool ok = true;
        std::size_t offset = 0;

        while (offset < content.size())
        {
            const DWORD chunk = static_cast<DWORD>(
                std::min<std::size_t>(content.size() - offset, 1u << 20));
            DWORD written = 0;

            if (!WriteFile(file, content.data() + offset, chunk, &written, nullptr)
                || written == 0)
            {
                ok = false;
                break;
            }

            offset += written;
        }

        if (ok)
            ok = FlushFileBuffers(file) != 0;

        const DWORD writeError = ok ? 0 : GetLastError();
        CloseHandle(file);

        if (!ok)
        {
            DeleteFileW(tempPath.c_str());
            error = "Cannot write temporary file. Windows error: "
                + std::to_string(writeError);
            return false;
        }

        if (!MoveFileExW(
                tempPath.c_str(),
                finalPath.c_str(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        {
            const DWORD code = GetLastError();
            DeleteFileW(tempPath.c_str());

            error = "Cannot replace database file. Windows error: "
                + std::to_string(code);
            return false;
        }

        return true;
    }

    // State file (tab separated):
    //   checked <TAB> <unix time of last successful check>
    //   etag    <TAB> <url> <TAB> <ETag from the last download>
    struct State
    {
        long long checked = 0;
        std::map<std::string, std::string> etags;
    };

    bool IsValidEtag(std::string_view etag)
    {
        if (etag.empty() || etag.size() > 256)
            return false;

        return std::all_of(etag.begin(), etag.end(), [](unsigned char c)
        {
            return c > 0x20 && c < 0x7F; // printable, no spaces/CR/LF
        });
    }

    State LoadState(const std::filesystem::path& statePath)
    {
        State state;
        std::ifstream file(statePath);
        std::string line;

        while (std::getline(file, line))
        {
            if (!line.empty() && line.back() == '\r')
                line.pop_back();

            const std::size_t t1 = line.find('\t');

            if (t1 == std::string::npos)
                continue;

            const std::string kind = line.substr(0, t1);

            if (kind == "checked")
            {
                state.checked = std::strtoll(line.c_str() + t1 + 1, nullptr, 10);
            }
            else if (kind == "etag")
            {
                const std::size_t t2 = line.find('\t', t1 + 1);

                if (t2 == std::string::npos)
                    continue;

                const std::string url = line.substr(t1 + 1, t2 - t1 - 1);
                const std::string etag = line.substr(t2 + 1);

                if (IsValidEtag(etag))
                    state.etags[url] = etag;
            }
        }

        return state;
    }

    bool SaveState(
        const std::filesystem::path& statePath,
        const State& state,
        std::string& error)
    {
        std::ostringstream content;
        content << "checked\t" << state.checked << '\n';

        for (const auto& entry : state.etags)
            content << "etag\t" << entry.first << '\t' << entry.second << '\n';

        return AtomicWrite(statePath, content.str(), error);
    }

    long long CurrentTimestamp()
    {
        return static_cast<long long>(std::time(nullptr));
    }

    struct WinHttpHandle
    {
        HINTERNET h = nullptr;
        ~WinHttpHandle() { if (h) WinHttpCloseHandle(h); }
    };

    struct BcryptAlgHandle
    {
        BCRYPT_ALG_HANDLE h = nullptr;
        ~BcryptAlgHandle() { if (h) BCryptCloseAlgorithmProvider(h, 0); }
    };

    struct BcryptKeyHandle
    {
        BCRYPT_KEY_HANDLE h = nullptr;
        ~BcryptKeyHandle() { if (h) BCryptDestroyKey(h); }
    };

    struct BcryptHashHandle
    {
        BCRYPT_HASH_HANDLE h = nullptr;
        ~BcryptHashHandle() { if (h) BCryptDestroyHash(h); }
    };

    std::filesystem::path SignaturePath(const std::filesystem::path& hashesPath)
    {
        return std::filesystem::path(hashesPath.wstring() + L".sig");
    }

    bool ReadWholeFile(const std::filesystem::path& path, std::string& out)
    {
        out.clear();
        std::ifstream file(path, std::ios::binary | std::ios::ate);

        if (!file)
            return false;

        const std::streamsize size = file.tellg();
        if (size <= 0 || static_cast<std::uintmax_t>(size) > MAX_RESPONSE_SIZE)
            return false;

        out.resize(static_cast<std::size_t>(size));
        file.seekg(0, std::ios::beg);

        if (!file.read(out.data(), size))
        {
            out.clear();
            return false;
        }

        return true;
    }

    // The local database is only trusted as an If-None-Match baseline when its
    // detached signature still matches the exact bytes on disk.
    bool IsLocalDatabaseSigned(const std::filesystem::path& hashesPath)
    {
        std::string content;
        std::string signature;

        if (!ReadWholeFile(hashesPath, content))
            return false;

        if (!ReadWholeFile(SignaturePath(hashesPath), signature))
            return false;

        std::string error;
        return Updater::verifyDetachedSignature(content, signature, error);
    }

    bool Sha256Digest(
        const std::string& data,
        std::array<std::uint8_t, 32>& digest,
        std::string& error)
    {
        BcryptAlgHandle alg;
        if (BCryptOpenAlgorithmProvider(
                &alg.h, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0)
        {
            error = "Cannot open SHA-256 provider";
            return false;
        }

        DWORD objectLength = 0;
        DWORD resultSize = 0;
        if (BCryptGetProperty(
                alg.h, BCRYPT_OBJECT_LENGTH,
                reinterpret_cast<PUCHAR>(&objectLength), sizeof(objectLength),
                &resultSize, 0) != 0 || objectLength == 0)
        {
            error = "Cannot query SHA-256 parameters";
            return false;
        }

        std::vector<std::uint8_t> objectBuffer(objectLength);
        BcryptHashHandle hashHandle;

        if (BCryptCreateHash(
                alg.h, &hashHandle.h, objectBuffer.data(), objectLength,
                nullptr, 0, 0) != 0)
        {
            error = "Cannot create SHA-256 hash handle";
            return false;
        }

        if (BCryptHashData(
                hashHandle.h,
                reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())),
                static_cast<ULONG>(data.size()), 0) != 0
            || BCryptFinishHash(
                hashHandle.h, digest.data(),
                static_cast<ULONG>(digest.size()), 0) != 0)
        {
            error = "SHA-256 computation failed";
            return false;
        }

        return true;
    }

    // Reads one response header as printable ASCII; empty if absent.
    std::string QueryHeaderAscii(HINTERNET request, DWORD infoLevel)
    {
        DWORD size = 0;

        WinHttpQueryHeaders(
            request, infoLevel, WINHTTP_HEADER_NAME_BY_INDEX,
            WINHTTP_NO_OUTPUT_BUFFER, &size, WINHTTP_NO_HEADER_INDEX);

        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER
            || size < sizeof(wchar_t))
        {
            return {};
        }

        std::wstring buffer(size / sizeof(wchar_t), L'\0');

        if (!WinHttpQueryHeaders(
                request, infoLevel, WINHTTP_HEADER_NAME_BY_INDEX,
                &buffer[0], &size, WINHTTP_NO_HEADER_INDEX))
        {
            return {};
        }

        buffer.resize(size / sizeof(wchar_t));

        std::string out;

        for (wchar_t c : buffer)
        {
            if (c <= 0x20 || c >= 0x7F)
                return {};

            out.push_back(static_cast<char>(c));
        }

        return out;
    }
}

std::vector<std::string> Updater::defaultSources()
{
    return { DEFAULT_SOURCE };
}

std::vector<std::string> Updater::loadSources(
    const std::filesystem::path& configPath)
{
    std::vector<std::string> sources;
    std::ifstream file(configPath);
    std::string line;

    while (std::getline(file, line))
    {
        const std::string_view trimmed = TrimView(line);

        if (trimmed.empty() || trimmed[0] == '#')
            continue;

        if (trimmed.rfind("https://", 0) == 0)
            sources.emplace_back(trimmed);
    }

    if (sources.empty())
        return defaultSources();

    return sources;
}

Updater::FetchStatus Updater::httpGet(
    const std::string& url,
    const std::string& etag,
    std::string& response,
    std::string& newEtag,
    std::string& error)
{
    response.clear();
    newEtag.clear();
    error.clear();

    if (url.rfind("https://", 0) != 0)
    {
        error = "HTTPS is required";
        return FetchStatus::Error;
    }

    const int required = MultiByteToWideChar(
        CP_UTF8, 0, url.c_str(), -1, nullptr, 0);

    if (required <= 1)
    {
        error = "Invalid URL";
        return FetchStatus::Error;
    }

    std::wstring wideUrl(static_cast<std::size_t>(required), L'\0');

    if (!MultiByteToWideChar(
            CP_UTF8, 0, url.c_str(), -1, &wideUrl[0], required))
    {
        error = "Cannot convert URL";
        return FetchStatus::Error;
    }

    wideUrl.resize(static_cast<std::size_t>(required - 1));

    URL_COMPONENTS components{};
    components.dwStructSize = sizeof(components);
    components.dwSchemeLength = static_cast<DWORD>(-1);
    components.dwHostNameLength = static_cast<DWORD>(-1);
    components.dwUrlPathLength = static_cast<DWORD>(-1);
    components.dwExtraInfoLength = static_cast<DWORD>(-1);

    if (!WinHttpCrackUrl(wideUrl.c_str(), 0, 0, &components)
        || components.nScheme != INTERNET_SCHEME_HTTPS)
    {
        error = "Cannot parse URL (HTTPS required)";
        return FetchStatus::Error;
    }

    const std::wstring host(components.lpszHostName, components.dwHostNameLength);
    std::wstring path(components.lpszUrlPath, components.dwUrlPathLength);

    if (components.dwExtraInfoLength > 0)
        path.append(components.lpszExtraInfo, components.dwExtraInfoLength);

    if (path.empty())
        path = L"/";

    WinHttpHandle session;
    session.h = WinHttpOpen(
        L"BladeAntivirus/1.0",
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0);

    if (!session.h)
    {
        error = "WinHttpOpen failed";
        return FetchStatus::Error;
    }

    WinHttpSetTimeouts(session.h, 10000, 10000, 15000, 20000);

    WinHttpHandle connection;
    connection.h = WinHttpConnect(session.h, host.c_str(), components.nPort, 0);

    if (!connection.h)
    {
        error = "WinHttpConnect failed";
        return FetchStatus::Error;
    }

    WinHttpHandle request;
    request.h = WinHttpOpenRequest(
        connection.h,
        L"GET",
        path.c_str(),
        nullptr,
        WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES,
        WINHTTP_FLAG_SECURE);

    if (!request.h)
    {
        error = "WinHttpOpenRequest failed";
        return FetchStatus::Error;
    }

    // WinHTTP follows redirects itself (relative Location included);
    // https -> http downgrades are refused.
    DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
    WinHttpSetOption(
        request.h, WINHTTP_OPTION_REDIRECT_POLICY,
        &redirectPolicy, sizeof(redirectPolicy));

#ifdef WINHTTP_OPTION_DECOMPRESSION
    DWORD decompression = WINHTTP_DECOMPRESSION_FLAG_ALL;
    WinHttpSetOption(
        request.h, WINHTTP_OPTION_DECOMPRESSION,
        &decompression, sizeof(decompression)); // less traffic; failure is harmless
#endif

    if (IsValidEtag(etag))
    {
        const std::wstring header =
            L"If-None-Match: " + std::wstring(etag.begin(), etag.end());

        WinHttpAddRequestHeaders(
            request.h,
            header.c_str(),
            static_cast<DWORD>(header.size()),
            WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
    }

    if (!WinHttpSendRequest(
            request.h, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
            WINHTTP_NO_REQUEST_DATA, 0, 0, 0)
        || !WinHttpReceiveResponse(request.h, nullptr))
    {
        error = "HTTPS request failed. Windows error: "
            + std::to_string(GetLastError());
        return FetchStatus::Error;
    }

    DWORD statusCode = 0;
    DWORD statusSize = sizeof(statusCode);

    if (!WinHttpQueryHeaders(
            request.h,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX,
            &statusCode,
            &statusSize,
            WINHTTP_NO_HEADER_INDEX))
    {
        error = "Could not query HTTP status code";
        return FetchStatus::Error;
    }

    if (statusCode == 304)
        return FetchStatus::NotModified;

    if (statusCode == 404 || statusCode == 410)
        return FetchStatus::NotFound;

    if (statusCode < 200 || statusCode >= 300)
    {
        error = "HTTP " + std::to_string(statusCode);
        return FetchStatus::Error;
    }

    const std::string receivedEtag =
        QueryHeaderAscii(request.h, WINHTTP_QUERY_ETAG);

    if (IsValidEtag(receivedEtag))
        newEtag = receivedEtag;

    std::vector<char> buffer(64 * 1024);

    for (;;)
    {
        DWORD downloaded = 0;

        if (!WinHttpReadData(
                request.h,
                buffer.data(),
                static_cast<DWORD>(buffer.size()),
                &downloaded))
        {
            error = "Cannot read response";
            response.clear();
            return FetchStatus::Error;
        }

        if (downloaded == 0)
            break;

        if (response.size() + downloaded > MAX_RESPONSE_SIZE)
        {
            error = "File exceeds the "
                + std::to_string(MAX_RESPONSE_SIZE / (1024u * 1024u))
                + " MB limit";
            response.clear();
            return FetchStatus::Error;
        }

        response.append(buffer.data(), downloaded);
    }

    if (response.empty())
    {
        error = "Empty response";
        return FetchStatus::Error;
    }

    return FetchStatus::Ok;
}

bool Updater::verifyDetachedSignature(
    const std::string& data,
    const std::string& signature,
    std::string& error)
{
    error.clear();

    // RSA-2048 signatures are always 256 bytes.
    if (signature.size() != 256)
    {
        error = "Invalid signature size (expected 256 bytes)";
        return false;
    }

    BcryptAlgHandle rsaAlg;
    if (BCryptOpenAlgorithmProvider(
            &rsaAlg.h, BCRYPT_RSA_ALGORITHM, nullptr, 0) != 0)
    {
        error = "Cannot open RSA provider";
        return false;
    }

    BcryptKeyHandle key;
    if (BCryptImportKeyPair(
            rsaAlg.h, nullptr, BCRYPT_RSAPUBLIC_BLOB, &key.h,
            const_cast<PUCHAR>(kDatabasePublicKeyBlob),
            static_cast<ULONG>(kDatabasePublicKeyBlobSize), 0) != 0)
    {
        error = "Cannot import embedded database public key";
        return false;
    }

    std::array<std::uint8_t, 32> digest{};
    if (!Sha256Digest(data, digest, error))
        return false;

    BCRYPT_PKCS1_PADDING_INFO padding{};
    padding.pszAlgId = BCRYPT_SHA256_ALGORITHM;

    const NTSTATUS status = BCryptVerifySignature(
        key.h,
        &padding,
        digest.data(),
        static_cast<ULONG>(digest.size()),
        reinterpret_cast<PUCHAR>(const_cast<char*>(signature.data())),
        static_cast<ULONG>(signature.size()),
        BCRYPT_PAD_PKCS1);

    if (status != 0)
    {
        error = "Signature verification failed";
        return false;
    }

    return true;
}

bool Updater::updateHashes(
    const std::filesystem::path& hashesPath,
    const std::filesystem::path& statePath,
    const std::vector<std::string>& sources,
    std::string& status,
    bool force,
    std::function<void(const std::string&)> progressCallback)
{
    State state = LoadState(statePath);
    const long long now = CurrentTimestamp();

    std::error_code ec;
    const bool databaseExists = std::filesystem::is_regular_file(hashesPath, ec);

    if (!force && databaseExists
        && state.checked > 0
        && now >= state.checked
        && now - state.checked < UPDATE_INTERVAL_SECONDS)
    {
        status = "[SKIP] Next check in less than 1 hour.\nHash database is up to date.";
        return true;
    }

    const bool localSigned = databaseExists && IsLocalDatabaseSigned(hashesPath);

    struct Part
    {
        std::string url;
        std::string etag;
        std::string rawContent;
        std::string signature;
        std::vector<Digest> digests;
        bool downloaded = false;
    };

    std::vector<Part> parts;
    std::string error;

    const auto fail = [&status](const std::string& message)
    {
        status = "[ERROR] " + message + "\nThe previous database was kept.";
        return false;
    };

    // Downloads and verifies the detached signature for rawContent, then
    // parses hashes. Nothing touches the database on disk unless this passes.
    const auto verifyContent = [&](const std::string& url,
                                   const std::string& rawContent,
                                   Part& part) -> bool
    {
        std::string signature;
        std::string signatureEtag;
        const FetchStatus sigResult =
            httpGet(url + ".sig", {}, signature, signatureEtag, error);

        if (sigResult != FetchStatus::Ok)
        {
            error = "Signature download failed for " + url + ": "
                + (sigResult == FetchStatus::NotFound
                    ? std::string("HTTP 404 (unsigned feed rejected)")
                    : (error.empty() ? std::string("download failed") : error));
            return false;
        }

        std::string verifyError;
        if (!verifyDetachedSignature(rawContent, signature, verifyError))
        {
            error = "Signature verification failed for " + url + ": " + verifyError;
            return false;
        }

        std::vector<Digest> digests;
        ParseHashes(rawContent, digests);

        if (digests.empty())
        {
            error = url + ": no valid SHA-256 hashes in the file";
            return false;
        }

        part.rawContent = rawContent;
        part.signature = std::move(signature);
        part.digests = std::move(digests);
        part.downloaded = true;
        return true;
    };

    bool lastDownloadNotFound = false;

    const auto downloadAndVerify = [&](const std::string& url, Part& part) -> bool
    {
        lastDownloadNotFound = false;
        std::string response;
        std::string newEtag;

        const FetchStatus result = httpGet(url, {}, response, newEtag, error);
        if (result != FetchStatus::Ok)
        {
            lastDownloadNotFound = (result == FetchStatus::NotFound);
            error = url + ": "
                + (result == FetchStatus::NotFound
                    ? std::string("HTTP 404")
                    : (error.empty() ? std::string("download failed") : error));
            return false;
        }

        if (!verifyContent(url, response, part))
            return false;

        part.etag = newEtag;
        return true;
    };

    // Pass 1: conditional requests (If-None-Match) only when the local
    // database's own signature verifies; otherwise fetch in full.
    for (const std::string& source : sources)
    {
        const std::size_t marker = source.find("{part}");
        const bool split = marker != std::string::npos;

        for (int i = 0; i < (split ? MAX_PARTS : 1); ++i)
        {
            std::string url = source;

            if (split)
                url.replace(marker, 6, PartName(i));

            if (progressCallback)
            {
                progressCallback(
                    "Checking hash list " + std::to_string(parts.size() + 1) + "...");
            }

            const auto known = state.etags.find(url);
            const std::string etag =
                (!force && localSigned && known != state.etags.end())
                ? known->second
                : std::string();

            Part part;
            part.url = url;

            if (!etag.empty())
            {
                std::string response;
                std::string newEtag;
                const FetchStatus result =
                    httpGet(url, etag, response, newEtag, error);

                if (result == FetchStatus::NotModified)
                {
                    part.etag = etag; // 304: unchanged and local signature valid
                    parts.push_back(std::move(part));
                    continue;
                }

                if (result == FetchStatus::Ok)
                {
                    if (!verifyContent(url, response, part))
                        return fail(error);

                    part.etag = newEtag;
                    parts.push_back(std::move(part));
                    continue;
                }

                // NotFound / Error with an ETag: retry once unconditionally.
            }

            if (progressCallback)
                progressCallback("Downloading " + url);

            if (!downloadAndVerify(url, part))
            {
                if (split && i > 0 && lastDownloadNotFound)
                    break; // end of a {part}-split list

                return fail(error);
            }

            parts.push_back(std::move(part));
        }
    }

    if (parts.empty())
        return fail("No sources configured");

    const bool anyChanged = std::any_of(
        parts.begin(), parts.end(),
        [](const Part& p) { return p.downloaded; });

    if (!anyChanged && databaseExists && localSigned)
    {
        state.checked = now;

        std::string stateError;
        SaveState(statePath, state, stateError);

        status = "[OK] Hash database signature is valid and up to date.";
        return true;
    }

    // Pass 2: any source that answered 304 still needs its content when a
    // different source changed and we have to rebuild the merged file.
    for (Part& part : parts)
    {
        if (part.downloaded)
            continue;

        if (progressCallback)
            progressCallback("Downloading " + part.url);

        if (!downloadAndVerify(part.url, part))
            return fail(error);
    }

    // Union of all files (order preserved, duplicates removed).
    std::vector<Digest> merged;
    std::unordered_set<Digest, DigestHash> seen;

    for (const Part& part : parts)
    {
        for (const Digest& d : part.digests)
        {
            if (merged.size() >= MAX_HASH_ENTRIES)
                break;

            if (seen.insert(d).second)
                merged.push_back(d);
        }
    }

    // Sanity check: a broken or emptied source must not wipe a good database.
    if (databaseExists)
    {
        const std::uintmax_t oldBytes = std::filesystem::file_size(hashesPath, ec);
        const std::size_t oldCount = ec ? 0 : static_cast<std::size_t>(oldBytes / 65);

        if (oldCount >= 1000 && merged.size() < oldCount / 2)
        {
            return fail(
                "New lists contain " + std::to_string(merged.size())
                + " hashes, less than half of the current "
                + std::to_string(oldCount));
        }
    }

    if (progressCallback)
        progressCallback("Writing database...");

    if (parts.size() == 1)
    {
        // Single source: store the exact verified bytes and their detached
        // signature so local signature checks keep working afterwards.
        if (!AtomicWrite(hashesPath, parts[0].rawContent, error))
            return fail(error);

        if (!AtomicWrite(SignaturePath(hashesPath), parts[0].signature, error))
        {
            std::error_code removeEc;
            std::filesystem::remove(SignaturePath(hashesPath), removeEc);
            return fail(error);
        }
    }
    else
    {
        // Multiple sources were merged locally: a single upstream detached
        // signature cannot cover the merged file, so remove any stale .sig.
        std::string output;
        output.reserve(merged.size() * 65);

        for (const Digest& d : merged)
            AppendDigest(output, d);

        if (!AtomicWrite(hashesPath, output, error))
            return fail(error);

        std::error_code removeEc;
        std::filesystem::remove(SignaturePath(hashesPath), removeEc);
    }

    // Remember ETags only after the database was written successfully.
    state.checked = now;

    for (const Part& part : parts)
    {
        if (part.etag.empty())
            state.etags.erase(part.url);
        else
            state.etags[part.url] = part.etag;
    }

    std::string stateError;
    const bool stateSaved = SaveState(statePath, state, stateError);

    std::ostringstream report;
    report << "[OK] " << merged.size() << " hashes from "
           << parts.size() << " file(s).";

    if (!stateSaved)
        report << "\n[WARNING] Could not save update timer: " << stateError;

    status = report.str();
    return true;
}
