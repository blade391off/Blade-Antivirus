#pragma once

#include <array>
#include <cstddef>
#include <filesystem>
#include <string>
#include <unordered_map>
#include <unordered_set>

class HashDetector {
public:
    using Digest = std::array<unsigned char, 32>;

    bool loadDatabase(const std::string& path);
    bool loadDatabase(const std::filesystem::path& path);

    // Load from a SQLite database (.db). Returns false if the file is not
    // a valid SQLite database or the table is missing.
    bool loadSqliteDatabase(const std::filesystem::path& path);

    bool contains(const std::string& sha256) const;
    bool contains(const Digest& digest) const;

    // Returns the threat name for a hash, or empty string if unknown.
    std::string threatName(const std::string& sha256) const;

    std::size_t size() const;

private:
    std::unordered_set<std::string> hashes;
    std::unordered_map<std::string, std::string> threatNames;
};