#include "hash_detector.h"

#include <QtSql/QSqlDatabase>
#include <QtSql/QSqlQuery>
#include <QtSql/QSqlError>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <utility>

namespace
{
    std::string normalizeHash(std::string value)
    {
        value.erase(
            std::remove_if(
                value.begin(),
                value.end(),
                [](unsigned char c)
                {
                    return std::isspace(c) != 0;
                }
            ),
            value.end()
        );

        std::transform(
            value.begin(),
            value.end(),
            value.begin(),
            [](unsigned char c)
            {
                return static_cast<char>(std::tolower(c));
            }
        );

        return value;
    }

    bool isValidSha256(const std::string& hash)
    {
        if (hash.size() != 64)
            return false;

        return std::all_of(
            hash.begin(),
            hash.end(),
            [](unsigned char c)
            {
                return std::isxdigit(c) != 0;
            }
        );
    }

    std::string digestToHex(const HashDetector::Digest& digest)
    {
        std::ostringstream stream;

        stream << std::hex << std::setfill('0');

        for (const unsigned char byte : digest)
        {
            stream << std::setw(2)
                << static_cast<unsigned int>(byte);
        }

        return stream.str();
    }
}

bool HashDetector::loadDatabase(const std::string& path)
{
    return loadDatabase(std::filesystem::path(path));
}

bool HashDetector::loadDatabase(const std::filesystem::path& path)
{
    // Try SQLite first (modern format).
    if (loadSqliteDatabase(path))
        return true;

    // Fall back to plain text (legacy format).
    std::error_code ec;

    if (!std::filesystem::exists(path, ec) || ec)
        return false;

    if (!std::filesystem::is_regular_file(path, ec) || ec)
        return false;

    std::ifstream file(path, std::ios::in);

    if (!file.is_open())
        return false;

    std::unordered_set<std::string> loadedHashes;
    std::string line;

    while (std::getline(file, line))
    {
        line = normalizeHash(std::move(line));

        if (!isValidSha256(line))
            continue;

        loadedHashes.insert(std::move(line));
    }

    if (file.bad())
        return false;

    if (loadedHashes.empty())
        return false;

    hashes = std::move(loadedHashes);

    return true;
}

bool HashDetector::loadSqliteDatabase(const std::filesystem::path& path)
{
    std::error_code ec;

    if (!std::filesystem::exists(path, ec) || ec)
        return false;

    if (!std::filesystem::is_regular_file(path, ec) || ec)
        return false;

    // Check SQLite magic header.
    std::ifstream file(path, std::ios::binary);

    if (!file.is_open())
        return false;

    char magic[16]{};
    file.read(magic, 16);

    if (std::string(magic, 15) != "SQLite format 3")
        return false;

    file.close();

    // Open with QtSql.
    const QString connectionName = QString::fromLatin1("hashdb_%1").arg(
        QString::number(reinterpret_cast<quintptr>(this), 16));

    {
        QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE", connectionName);
        db.setDatabaseName(QString::fromStdWString(path.wstring()));

        if (!db.open())
            return false;

        QSqlQuery query(db);
        query.prepare("SELECT sha256, threat_name FROM hashes");

        if (!query.exec())
        {
            db.close();
            QSqlDatabase::removeDatabase(connectionName);
            return false;
        }

        std::unordered_set<std::string> loadedHashes;
        std::unordered_map<std::string, std::string> loadedNames;

        while (query.next())
        {
            const std::string hash = normalizeHash(query.value(0).toString().toStdString());

            if (!isValidSha256(hash))
                continue;

            loadedHashes.insert(hash);

            const std::string name = query.value(1).toString().toStdString();

            if (!name.empty())
                loadedNames[hash] = name;
        }

        db.close();
        QSqlDatabase::removeDatabase(connectionName);

        if (loadedHashes.empty())
            return false;

        hashes = std::move(loadedHashes);
        threatNames = std::move(loadedNames);

        return true;
    }
}

std::string HashDetector::threatName(const std::string& sha256) const
{
    const std::string normalized = normalizeHash(sha256);

    auto it = threatNames.find(normalized);

    if (it != threatNames.end())
        return it->second;

    return {};
}

bool HashDetector::contains(const std::string& sha256) const
{
    const std::string normalized = normalizeHash(sha256);

    if (!isValidSha256(normalized))
        return false;

    return hashes.find(normalized) != hashes.end();
}

bool HashDetector::contains(const Digest& digest) const
{
    return contains(digestToHex(digest));
}

std::size_t HashDetector::size() const
{
    return hashes.size();
}