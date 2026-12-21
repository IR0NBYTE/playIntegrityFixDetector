#include <jni.h>
#include <string>
#include <unistd.h>
#include <fstream>
#include <sys/system_properties.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <cerrno>
#include <poll.h>
#include <vector>
#include <map>
#include <memory>
#include <cstring>
#include <strings.h>
#include <dirent.h>
#include <chrono>
#include <algorithm>
#include <random>
#include <functional>
#include <cstdlib>
#include <cctype>
#include <android/api-level.h>
#include <dlfcn.h>
#include <link.h>
#include <elf.h>
#include <inttypes.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <time.h>
#include <signal.h>
#include <sys/wait.h>

#ifdef IS_DEBUG_BUILD
#include <android/log.h>
#define LOGD(fmt, ...) __android_log_print(ANDROID_LOG_DEBUG, "pifd", fmt, ##__VA_ARGS__)
#else
#define LOGD(fmt, ...) ((void)0)
#endif

class ScopedFile {
private:
    FILE* fp;
public:
    explicit ScopedFile(const char* path, const char* mode) : fp(fopen(path, mode)) {}
    ~ScopedFile() { if (fp) fclose(fp); }

    operator FILE*() const { return fp; }
    bool isOpen() const { return fp != nullptr; }

    ScopedFile(const ScopedFile&) = delete;
    ScopedFile& operator=(const ScopedFile&) = delete;
};

static constexpr jint DETECTION_DEBUGGER    = 0x001;
static constexpr jint DETECTION_FRIDA       = 0x002;
static constexpr jint DETECTION_ZYGISK      = 0x004;
static constexpr jint DETECTION_PIF         = 0x008;
static constexpr jint DETECTION_BOOTLOADER  = 0x010;
static constexpr jint DETECTION_SIGNATURE   = 0x020;
static constexpr jint DETECTION_TRICKYSTORE = 0x040;
static constexpr jint DETECTION_PROP_SPOOF  = 0x080;
static constexpr jint DETECTION_ROOT_HIDER  = 0x100;
static constexpr jint DETECTION_PIF_STREAM  = 0x200;
static constexpr jint DETECTION_CANARY_FP   = 0x400;
static constexpr jint DETECTION_TSEE        = 0x800;
static constexpr jint DETECTION_PIF_RUST    = 0x1000;
static constexpr jint DETECTION_TREAT_WHEEL = 0x2000;

static constexpr jint DETECTION_ATTEST_ANOMALY = 0x4000;

static constexpr jint DETECTION_ATTEST_FORGERY = 0x8000;

// Set by the Kotlin layer only, declared here so nativeAllFlagsMask() stays
// equal to DetectionResult.ALL_FLAGS_MASK.
static constexpr jint DETECTION_ATTEST_REVOKED = 0x10000;

static constexpr jint DETECTION_ATTEST_CROSS_SOURCE = 0x20000;

static constexpr jint DETECTION_ATTEST_SOFTWARE = 0x40000;

static constexpr jint DETECTION_ATTEST_VALIDITY = 0x80000;

static constexpr jint DETECTION_ATTEST_VERSION = 0x100000;

static constexpr jint DETECTION_ATTEST_SHAPE = 0x200000;

// Row identity only. Nothing sets this bit: a module-hash mismatch is also what
// a staged mainline update produces, so it cannot convict on its own.
static constexpr jint DETECTION_ATTEST_MODULE_HASH = 0x400000;

static constexpr jint DETECTION_CODE_INTEGRITY = 0x800000;


static jclass findClassChecked(JNIEnv* env, const char* name) {
    jclass c = env->FindClass(name);
    if (!c && env->ExceptionCheck()) env->ExceptionClear();
    return c;
}

static jmethodID getMethodChecked(JNIEnv* env, jclass c, const char* name, const char* sig) {
    jmethodID m = env->GetMethodID(c, name, sig);
    if (!m && env->ExceptionCheck()) env->ExceptionClear();
    return m;
}

static jmethodID getStaticMethodChecked(JNIEnv* env, jclass c, const char* name, const char* sig) {
    jmethodID m = env->GetStaticMethodID(c, name, sig);
    if (!m && env->ExceptionCheck()) env->ExceptionClear();
    return m;
}

static jfieldID getFieldChecked(JNIEnv* env, jclass c, const char* name, const char* sig) {
    jfieldID f = env->GetFieldID(c, name, sig);
    if (!f && env->ExceptionCheck()) env->ExceptionClear();
    return f;
}

template <typename T>
class LocalRef {
    JNIEnv* env_;
    T ref_;
public:
    LocalRef(JNIEnv* env, T ref) : env_(env), ref_(ref) {}
    ~LocalRef() { if (ref_) env_->DeleteLocalRef(ref_); }

    LocalRef(const LocalRef&) = delete;
    LocalRef& operator=(const LocalRef&) = delete;
    LocalRef(LocalRef&& o) noexcept : env_(o.env_), ref_(o.ref_) { o.ref_ = nullptr; }

    operator T() const { return ref_; }
    T get() const { return ref_; }
    explicit operator bool() const { return ref_ != nullptr; }
};

static const std::string base64Chars =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "abcdefghijklmnopqrstuvwxyz"
        "0123456789+/";

static std::string Deobfuscate(const std::string &input) {
    const char key[] = "0XDALI";
    constexpr size_t keyLength = 6;
    std::string output = input;
    for (size_t i = 0; i < input.length(); ++i)
        output[i] = input[i] ^ key[i % keyLength];
    return output;
}

static std::string base64_decode(const std::string &input) {
    std::vector<int> T(256, -1);
    for (int i = 0; i < 64; i++)
        T[base64Chars[i]] = i;
    std::string output;
    // Unsigned, because every literal over five characters shifts bits out
    // of the top, which on a signed int is undefined behaviour.
    uint32_t val = 0;
    int valb = -8;
    for (unsigned char c : input) {
        if (T[c] == -1) break;
        val = (val << 6) + static_cast<uint32_t>(T[c]);
        valb += 6;
        if (valb >= 0) {
            output.push_back(static_cast<char>((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    return output;
}

// ::tolower on a plain char is undefined for bytes above 0x7F where char is
// signed (x86, x86_64), so every lowercase pass goes through unsigned char.
static char lowerChar(char c) {
    return static_cast<char>(::tolower(static_cast<unsigned char>(c)));
}

namespace prop {
    static const char* const kBuildFingerprint   = "QjdqIzkgXDxqJyUnVz02MT4gXiw=";
    static const char* const kProductModel       = "QjdqMT4mVC0nNWIkXzwhLQ==";
    static const char* const kProductBrand       = "QjdqMT4mVC0nNWIrQjkqJQ==";
    static const char* const kProductDevice      = "QjdqMT4mVC0nNWItVS4tIik=";
    static const char* const kBuildType          = "QjdqIzkgXDxqNTU5VQ==";
    static const char* const kBuildTags          = "QjdqIzkgXDxqNS0uQw==";
    static const char* const kBuildFlavor        = "QjdqIzkgXDxqJyAoRjc2";
    static const char* const kProductBoard       = "QjdqMT4mVC0nNWIrXzk2JQ==";
    static const char* const kBuildId            = "QjdqIzkgXDxqKCg=";
    static const char* const kSystemBuildId      = "QjdqMjU6RD0pby48WTQgbyUt";
    static const char* const kVerifiedBootState  = "QjdqIyMmRHYyJD4gVjEhJS4mXyw3NS09VQ==";
    static const char* const kBootloader         = "QjdqIyMmRHYmLiM9XDclJSk7";
    static const char* const kVerityMode         = "QjdqIyMmRHYyJD4gRCEpLigs";
    static const char* const kFlashLocked        = "QjdqIyMmRHYiLS06WHYoLi8iVTw=";
    static const char* const kVbmetaDeviceState  = "QjdqIyMmRHYyIyEsRDlqJSk/WTshHj89USwh";
    static const char* const kDebuggable         = "QjdqJSkrRT8jIC4lVQ==";
    static const char* const kSecure             = "QjdqMikqRSoh";
    static const char* const kOemUnlockAllowed   = "QyE3byMsXQcxLyAmUzMbICAlXy8hJQ==";

    // The rest of the android.os.Build table (reason 810). The fields that
    // read kBuildId, kProductDevice, kProductBrand, kProductModel, kBuildTags,
    // kBuildType, kBuildFingerprint and kSystemSecurityPatch reuse those.
    static const char* const kProductName        = "QjdqMT4mVC0nNWInUTUh";
    static const char* const kProductManufacturer = "QjdqMT4mVC0nNWIkUTYxJy0qRC02JD4=";
    static const char* const kVersionIncremental = "QjdqIzkgXDxqNyk7QzErL2IgXjs2JCEsXiwlLQ==";
    static const char* const kVersionRelease     = "QjdqIzkgXDxqNyk7QzErL2I7VTQhID8s";

    // ro.board.first_api_level and the two anchors it is placed against
    // (reason 811).
    static const char* const kBoardFirstApiLevel   = "QjdqIyMoQjxqJyU7QywbIDwgbzQhNykl";
    static const char* const kProductFirstApiLevel = "QjdqMT4mVC0nNWIvWSo3NRMoQDEbLSk/VTQ=";
    static const char* const kVendorApiLevel       = "QjdqNyknVDc2by05WQcoJDosXA==";

    // Cross-source comparison inputs. These are read and handed to the Kotlin
    // layer verbatim; nothing in the native scan compares them.
    static const char* const kSystemSecurityPatch = "QjdqIzkgXDxqNyk7QzErL2I6VTsxMyU9SQc0IDgqWA==";
    static const char* const kVendorSecurityPatch = "QjdqNyknVDc2by48WTQgbz8sUy02KDgwbyglNS8h";
    static const char* const kVbmetaDigest        = "QjdqIyMmRHYyIyEsRDlqJSUuVSsw";
    static const char* const kVbmetaHashAlg       = "QjdqIyMmRHYyIyEsRDlqKS06WAclLSs=";

    static const char* const kAll[] = {
        kBuildFingerprint, kProductModel, kProductBrand, kProductDevice,
        kBuildType, kBuildTags, kBuildFlavor, kProductBoard, kBuildId,
        kSystemBuildId, kVerifiedBootState, kBootloader, kVerityMode,
        kFlashLocked, kVbmetaDeviceState, kDebuggable, kSecure,
        kOemUnlockAllowed,
        kSystemSecurityPatch, kVendorSecurityPatch, kVbmetaDigest, kVbmetaHashAlg,
        kProductName, kProductManufacturer, kVersionIncremental, kVersionRelease,
        kBoardFirstApiLevel, kProductFirstApiLevel, kVendorApiLevel,
    };
}

static std::string decodeProp(const char* encoded) {
    return Deobfuscate(base64_decode(encoded));
}

static bool isValidPropName(const std::string& name) {
    if (name.empty() || name.size() > PROP_NAME_MAX) return false;
    if (name[0] < 'a' || name[0] > 'z') return false;
    for (char c : name) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                        c == '.' || c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

static void readProp(const char* encoded, char* out) {
    __system_property_get(decodeProp(encoded).c_str(), out);
}

namespace reason {
    /*
     * Why a bit was set, so a detection can be explained without attaching a
     * debugger to a user's phone. The value is grouped by the flag it belongs
     * to, family * 100 + member, which lets the Kotlin side route a code to its
     * row without a second lookup table.
     *
     * Codes are append-only. A shipped report carries raw integers, so reusing
     * a number would silently relabel every report already filed against it.
     */
    constexpr jint kTracerPidSet          = 101;
    constexpr jint kApplicationDebuggable = 102;

    constexpr jint kFridaPort27042        = 201;
    constexpr jint kFridaPort27043        = 202;
    constexpr jint kFridaProcfsSocket     = 203;
    constexpr jint kFridaThreadName       = 204;
    constexpr jint kFridaLibraryMapped    = 205;
    constexpr jint kFridaParentCmdline    = 206;

    constexpr jint kZygiskLibraryMapped   = 301;
    constexpr jint kZygiskEnvironment     = 302;
    constexpr jint kZygiskProperty        = 303;
    constexpr jint kRootModuleDirectory   = 304;
    constexpr jint kSuBinaryPresent       = 305;
    constexpr jint kBusyBoxPresent        = 306;
    constexpr jint kLegacyRootArtifact    = 307;
    constexpr jint kRootManagerInstalled  = 308;
    constexpr jint kZygiskModuleMounted   = 309;
    constexpr jint kZygiskContextNodes    = 310;

    constexpr jint kInlineHookPrologue    = 1001;
    constexpr jint kForeignExecMapping    = 1002;
    constexpr jint kGotEntryForeign       = 1003;
    constexpr jint kTextDivergence        = 1004;

    constexpr jint kMountTmpfsShadow      = 901;
    constexpr jint kMountAdbBind          = 902;
    constexpr jint kOverlayOnSystem       = 903;
    constexpr jint kExcessRwxMappings     = 904;
    constexpr jint kMountRootTmpfsSource  = 905;

    constexpr jint kBootStateNotGreen     = 501;
    constexpr jint kBootloaderUnlocked    = 502;
    constexpr jint kVerityDisabled        = 503;
    constexpr jint kFlashNotLocked        = 504;
    constexpr jint kVbmetaNotLocked       = 505;
    constexpr jint kRoDebuggable          = 506;
    constexpr jint kRoSecureOff           = 507;
    constexpr jint kOemUnlockAllowed      = 508;

    constexpr jint kBrandMismatch         = 801;
    constexpr jint kBuildIdentityMismatch = 802;
    constexpr jint kFlavorMismatch        = 803;
    constexpr jint kPropertyReadSlow      = 804;
    constexpr jint kBoardSocMismatch      = 805;
    constexpr jint kPropertyAreaPrivate   = 806;
    constexpr jint kPropertyAreaWiped     = 807;
    constexpr jint kPropertyNameOutOfOrder = 808;
    constexpr jint kPropertyNameOffPath   = 809;
    constexpr jint kBuildPropertyDrift    = 810;
    constexpr jint kBoardApiLevelCreatedEmpty = 811;

    /*
     * Collected for the duration of one engine run. The engine is entered from
     * a single worker thread and the sink is cleared on entry, so a thread_local
     * needs no lock and cannot bleed between runs.
     */
    thread_local std::vector<jint> g_sink;

    inline void note(jint code) { g_sink.push_back(code); }
    inline void begin() { g_sink.clear(); }
}

/*
 * Bounded reads of the files these checks walk.
 *
 * Every one of them lives under /proc or /dev, and anything holding root can
 * bind mount something else over such a path. A fifo, or a file that never
 * reaches EOF, would otherwise stop a scan here for good, and a scan that never
 * returns shows no verdict at all, which a user reads as nothing found. A hang
 * is a worse outcome than a miss, so every read carries a budget.
 *
 * The caps sit far above what the real files reach. On the bench the largest
 * /proc/self/maps is a few thousand lines, mountinfo under a thousand and
 * cpuinfo under a hundred, so nothing legitimate comes close. A read that
 * trips a cap is abandoned where it stands and the check reports nothing,
 * which is already what an unreadable file does here: a reading this code
 * could not finish must not convict.
 */
namespace procread {
    constexpr size_t kMaxLines = 100000;
    constexpr size_t kMaxBytes = 8u << 20;

    struct Budget {
        size_t maxLines = kMaxLines;
        size_t maxBytes = kMaxBytes;
        size_t lines = 0;
        size_t bytes = 0;
        bool spent = false;

        /*
         * False once either cap is reached, and false for every call after, so
         * a caller that keeps asking still stops.
         */
        bool take(size_t n) {
            if (spent) return false;
            lines++;
            bytes += n;
            if (lines > maxLines || bytes > maxBytes) {
                spent = true;
                return false;
            }
            return true;
        }
    };
}

__attribute__((always_inline))
static inline int isTraced() {
    ScopedFile f(Deobfuscate(base64_decode("Hyg2Li9mQz0oJ2M6RDkwND8=")).c_str(), "r");
    if (!f.isOpen())
        return -1;

    char line[512];
    procread::Budget budget;
    while (fgets(line, sizeof(line), f)) {
        if (!budget.take(strlen(line))) break;
        if (strncmp(line, "TracerPid:", 10) == 0)
            return atoi(line + 10) != 0 ? 1 : 0;
    }
    return -1;
}

__attribute__((always_inline))
static inline int detectSuspiciousParent() {
    ScopedFile fp(Deobfuscate(base64_decode("Hyg2Li9mQz0oJ2M6RDkwND8=")).c_str(), "r");
    if (!fp.isOpen())
        return -1;

    char line[512];
    pid_t ppid = -1;
    procread::Budget budget;
    while (fgets(line, sizeof(line), fp)) {
        if (!budget.take(strlen(line))) break;
        if (strncmp(line, "PPid:", 5) == 0) {
            ppid = atoi(line + 5);
            break;
        }
    }

    if (ppid <= 0)
        return -1;

    char path[512];
    int written = snprintf(path, sizeof(path),
        Deobfuscate(base64_decode("Hyg2Li9mFTxrIiEtXDEqJA==")).c_str(), ppid);
    if (written < 0 || written >= static_cast<int>(sizeof(path)))
        return -1;

    ScopedFile fp2(path, "r");
    if (!fp2.isOpen())
        return -1;

    char cmdline[512];
    size_t bytesRead = fread(cmdline, 1, sizeof(cmdline) - 1, fp2);
    cmdline[bytesRead] = '\0';

    if (strstr(cmdline, Deobfuscate(base64_decode("ViotJS0==")).c_str()))
        return 1;
    return 0;
}

/*
 * A maps line with the random parts of an app install path removed. On API
 * 30+ an app lives at <root>/~~<22 chars>==/<pkg>-<22 chars>==/, both
 * suffixes drawn fresh from the base64url alphabet on every install and
 * update, so a bare four letter needle such as "lspd" turns up in them by
 * chance. The root is /data/app/ on internal storage and
 * /mnt/expand/<uuid>/app/ on adopted storage, so the rule is not tied to
 * either: any path component that ends in "==" and starts with "~~" is
 * dropped whole, and one of the form <name>-<22 chars>== keeps <name> and
 * loses the suffix. The package name, the file name and every other
 * component are kept, so a needle in any of them still matches.
 */
static bool isBase64UrlChar(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '-' || c == '_';
}

static std::string withoutRandomInstallDirs(const std::string& line) {
    static const size_t kSuffix = 22;
    std::string out;
    out.reserve(line.size());
    size_t pos = 0;
    while (pos <= line.size()) {
        size_t end = line.find('/', pos);
        const bool last = end == std::string::npos;
        if (last) end = line.size();
        const size_t len = end - pos;
        size_t keep = len;
        bool drop = false;
        if (len >= 2 && line.compare(end - 2, 2, "==") == 0) {
            if (line.compare(pos, 2, "~~") == 0) {
                drop = true;
            } else if (len >= kSuffix + 4 && line[end - 2 - kSuffix - 1] == '-') {
                bool b64 = true;
                for (size_t k = end - 2 - kSuffix; k < end - 2; k++)
                    if (!isBase64UrlChar(line[k])) { b64 = false; break; }
                if (b64) keep = len - kSuffix - 3;
            }
        }
        if (!drop) {
            out.append(line, pos, keep);
            if (!last) out.push_back('/');
        }
        if (last) break;
        pos = end + 1;
    }
    return out;
}

// The library needles of the Zygisk arm, over one maps line.
static bool zygiskNeedleInMapsLine(const std::string& line) {
    const std::string hay = withoutRandomInstallDirs(line);
    return hay.find("rezygisk") != std::string::npos ||
           hay.find("zygisk_next") != std::string::npos ||
           hay.find("libzygisk_") != std::string::npos ||
           hay.find("libzygisk.so") != std::string::npos ||
           hay.find("libmagiskhide.so") != std::string::npos ||
           hay.find("zygisk_assistant") != std::string::npos ||
           hay.find("nohello") != std::string::npos ||
           hay.find("shamiko") != std::string::npos ||
           hay.find("lspd") != std::string::npos ||

           hay.find(Deobfuscate(base64_decode("SiEjKD8iby4hIjgmQg=="))) != std::string::npos ||
           hay.find("LSPosed") != std::string::npos ||
           hay.find("[anon:zygisk]") != std::string::npos;
}

/*
 * The pathname column of one /proc/<pid>/maps line, or empty when the line has
 * none. Five fields come first (range, perms, offset, dev, inode), then a run
 * of padding, then the name. The kernel pads a nameless line out to the name
 * column, so trailing whitespace is trimmed rather than taken as a name.
 */
static std::string mapsPathname(const std::string& line) {
    std::size_t pos = 0;
    for (int field = 0; field < 5; field++) {
        while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) pos++;
        if (pos >= line.size()) return std::string();
        while (pos < line.size() && line[pos] != ' ' && line[pos] != '\t') pos++;
    }
    while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) pos++;
    std::size_t end = line.size();
    while (end > pos && std::isspace(static_cast<unsigned char>(line[end - 1]))) end--;
    return line.substr(pos, end - pos);
}

/*
 * One of bionic's property context node arrays, named with PR_SET_VMA_ANON_NAME.
 * The whole name has to match: a name that only contains the phrase, a file
 * mapping under /dev/__properties__ and every other anonymous name are not it.
 */
static bool isContextNodeMapping(const std::string& line) {
    static const std::string needle =
        Deobfuscate(base64_decode("azkqLiJzYyE3NSkkECg2LjwsQiw9YS8mXiwhOThpXjcgJD8U"));
    return mapsPathname(line) == needle;
}

// The dynamic linker, which carries its own copy of the property code.
static bool isDynamicLinkerMapping(const std::string& line) {
    static const std::string linker = Deobfuscate(base64_decode("HzQtLycsQg=="));
    static const std::string linker64 = Deobfuscate(base64_decode("HzQtLycsQm5w"));
    const std::string path = mapsPathname(line);
    auto endsWith = [&path](const std::string& tail) {
        return path.size() >= tail.size() &&
               path.compare(path.size() - tail.size(), tail.size(), tail) == 0;
    };
    return endsWith(linker) || endsWith(linker64);
}

/*
 * Reason 310's verdict, kept pure so the self test can drive it.
 *
 * A normal dynamically linked process holds two context node arrays, the
 * linker's and libc's. Magisk's built-in Zygisk reads a property inside zygote
 * through its own copy of the property code, which maps a third, and every app
 * forked from that zygote inherits it. A freshly exec'd process never passed
 * through zygote, so it is the baseline for this device.
 *
 * The baseline only counts when the child ran, its maps were read to the end,
 * it was dynamically linked (so the linker's copy is in its count too) and it
 * held at least one array. Anything short of that is no finding.
 */
static bool contextNodeSurplus(bool childRead, bool childHasLinker,
                               int selfCount, int childCount) {
    if (!childRead || !childHasLinker) return false;
    if (childCount < 1) return false;
    return selfCount > childCount;
}

struct MapsCount {
    bool read = false;
    bool linker = false;
    int contextNodes = 0;
};

static void countMapsText(const std::string& text, MapsCount* out) {
    std::size_t start = 0;
    while (start < text.size()) {
        std::size_t nl = text.find('\n', start);
        if (nl == std::string::npos) nl = text.size();
        const std::string line = text.substr(start, nl - start);
        if (isContextNodeMapping(line)) out->contextNodes++;
        if (isDynamicLinkerMapping(line)) out->linker = true;
        start = nl + 1;
    }
}

/*
 * Runs /system/bin/cat /proc/self/maps as a fresh process and counts its maps.
 * The child gets an empty environment so nothing this process inherited can
 * preload into it. read is set only when the child exited 0, its output was
 * read to EOF inside the deadline and the budget, and the output was not empty.
 */
static MapsCount countFreshProcessMaps() {
    MapsCount result;
    int fds[2];
    if (pipe2(fds, O_CLOEXEC) != 0) return result;

    const std::string catPath = Deobfuscate(base64_decode("Hys9MjgsXXcmKCJmUzkw"));
    const std::string mapsPath = Deobfuscate(base64_decode("Hyg2Li9mQz0oJ2MkUSg3"));

    char* argv[] = {const_cast<char*>(catPath.c_str()),
                    const_cast<char*>(mapsPath.c_str()), nullptr};
    char* envp[] = {nullptr};

    /*
     * fork and execve rather than posix_spawn, which bionic only has from API
     * 28. Everything the child touches is built above, so between the fork and
     * the exec it calls only async-signal-safe functions.
     */
    const pid_t pid = fork();
    if (pid == 0) {
        if (fds[1] == STDOUT_FILENO) {
            fcntl(fds[1], F_SETFD, 0);
        } else if (dup2(fds[1], STDOUT_FILENO) < 0) {
            _exit(127);
        }
        const int devNull = open("/dev/null", O_RDWR);
        if (devNull >= 0) {
            dup2(devNull, STDIN_FILENO);
            dup2(devNull, STDERR_FILENO);
        }
        execve(catPath.c_str(), argv, envp);
        _exit(127);
    }
    close(fds[1]);
    if (pid < 0) {
        close(fds[0]);
        return result;
    }

    std::string text;
    bool eof = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    char buf[4096];
    while (true) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (left <= 0) break;
        struct pollfd pfd = {fds[0], POLLIN, 0};
        const int ready = poll(&pfd, 1, static_cast<int>(left));
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) break;
        const ssize_t n = read(fds[0], buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) break;
        if (n == 0) { eof = true; break; }
        if (text.size() + static_cast<std::size_t>(n) > procread::kMaxBytes) break;
        text.append(buf, static_cast<std::size_t>(n));
    }
    close(fds[0]);

    if (!eof) kill(pid, SIGKILL);
    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    const bool exitedClean = waited == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;

    if (!eof || !exitedClean || text.empty()) return result;
    result.read = true;
    countMapsText(text, &result);
    return result;
}

/*
 * Reason 310. Compares this process's context node arrays with a fresh
 * process's on the same device, so the count a device normally carries never
 * has to be hard coded.
 */
static bool detectContextNodeSurplus() {
    int selfCount = 0;
    std::ifstream maps(Deobfuscate(base64_decode("Hyg2Li9mQz0oJ2MkUSg3")));
    if (!maps.is_open()) return false;
    std::string line;
    procread::Budget budget;
    while (std::getline(maps, line)) {
        if (!budget.take(line.size() + 1)) return false;
        if (isContextNodeMapping(line)) selfCount++;
    }
    maps.close();
    if (selfCount == 0) return false;

    const MapsCount child = countFreshProcessMaps();
    return contextNodeSurplus(child.read, child.linker, selfCount, child.contextNodes);
}

__attribute__((always_inline))
static inline bool isZygiskActiveEnhanced() {
    bool found = false;
    bool libraryMapped = false;

    std::ifstream maps(Deobfuscate(base64_decode("Hyg2Li9mQz0oJ2MkUSg3")));
    if (maps.is_open()) {
        std::string line;
        procread::Budget budget;
        while (std::getline(maps, line)) {
            if (!budget.take(line.size() + 1)) break;
            if (line.find("libandroid_runtime.so") != std::string::npos &&
                line.find("rwxp") != std::string::npos) {
                libraryMapped = true;
                break;
            }

            if (zygiskNeedleInMapsLine(line)) {
                libraryMapped = true;
                break;
            }
        }
        maps.close();
    }
    if (libraryMapped) {
        reason::note(reason::kZygiskLibraryMapped);
        found = true;
    }

    if (getenv("ZYGISK_ENABLED") != nullptr ||
        getenv("MAGISK_VER_CODE") != nullptr) {
        reason::note(reason::kZygiskEnvironment);
        found = true;
    }

    char prop[PROP_VALUE_MAX] = {0};
    __system_property_get("ro.magisk.zygisk", prop);
    if (strlen(prop) > 0 && strcmp(prop, "0") != 0) {
        reason::note(reason::kZygiskProperty);
        found = true;
    }

    if (detectContextNodeSurplus()) {
        reason::note(reason::kZygiskContextNodes);
        found = true;
    }

    /*
     * One code covers the three directories: the reason text names a root
     * manager module directory rather than which manager owns it, and an app
     * that can see any of them has learned the same fact.
     */
    if (access("/data/adb/magisk", F_OK) == 0 ||
        access("/data/adb/ksu", F_OK) == 0 ||
        access("/data/adb/ap", F_OK) == 0) {
        reason::note(reason::kRootModuleDirectory);
        found = true;
    }

    return found;
}

__attribute__((always_inline))
static inline bool detectPIFSideEffects() {
    std::ifstream maps(Deobfuscate(base64_decode("Hyg2Li9mQz0oJ2MkUSg3")));
    if (maps.is_open()) {
        const std::string modulePif  = Deobfuscate(base64_decode("QDQlOCUnRD0jMyU9ST4tOQ=="));
        const std::string modulePifk = Deobfuscate(base64_decode("QDQlOCUnRD0jMyU9ST4rMyc="));
        const std::string dexAnon    = Deobfuscate(base64_decode("azkqLiJzVDkoNyUiHRwBGQ=="));

        std::string line;
        procread::Budget budget;
        while (std::getline(maps, line)) {
            if (!budget.take(line.size() + 1)) break;
            std::string lower = line;
            std::transform(lower.begin(), lower.end(), lower.begin(), lowerChar);
            if (lower.find(modulePif) != std::string::npos ||
                lower.find(modulePifk) != std::string::npos ||
                line.find(dexAnon) != std::string::npos) {
                maps.close();
                return true;
            }
        }
        maps.close();
    }

    const char* pifProps[] = {
        "ro.pif.enabled",
        "persist.pif.version",
        "persist.sys.pif.custom",
    };
    for (const char* prop : pifProps) {
        char value[PROP_VALUE_MAX] = {0};
        __system_property_get(prop, value);
        if (strlen(value) > 0) return true;
    }

    const char* paths[] = {
        "/system/etc/pif.json",
        "/data/local/tmp/pif.prop",
    };
    for (const char* path : paths) {
        if (access(path, F_OK) == 0) return true;
    }

    if (access(Deobfuscate(base64_decode("HzwlNS1mUTwmbiEmVC0oJD9mQDQlOCUnRD0jMyU9ST4tOWM=")).c_str(), F_OK) == 0)
        return true;
    if (access(Deobfuscate(base64_decode("HzwlNS1mUTwmbiEmVC0oJD9mQDQlOCUnRD0jMyU9ST4tORMvXyovbg==")).c_str(), F_OK) == 0)
        return true;

    std::string forkConfigs[] = {
        Deobfuscate(base64_decode("HzwlNS1mUTwmbiEmVC0oJD9mQDQlOCUnRD0jMyU9ST4tOWMqRSswLiFnQDEibzw7Xyg=")),
        Deobfuscate(base64_decode("HzwlNS1mUTwmbiEmVC0oJD9mQDQlOCUnRD0jMyU9ST4tOWMqRSswLiFnQDEibyY6XzY=")),
    };
    for (const auto& conf : forkConfigs) {
        if (access(conf.c_str(), F_OK) == 0) return true;
    }

    return false;
}

static bool detectTrickyStore() {
    std::string trickyPaths[] = {
        Deobfuscate(base64_decode("HzwlNS1mUTwmbjg7WTsvOBM6RDc2JGMiVSEmLjRnSDUo")),
        Deobfuscate(base64_decode("HzwlNS1mUTwmbjg7WTsvOBM6RDc2JGM9USojJDhnRCAw")),
        Deobfuscate(base64_decode("HzwlNS1mUTwmbjg7WTsvOBM6RDc2JGM6VTsxMyU9SQc0IDgqWHYwOTg=")),

        Deobfuscate(base64_decode("HzwlNS1mUTwmbiEmVC0oJD9mWz09IyMxWC0m")),
        Deobfuscate(base64_decode("HzwlNS1mUTwmbicsSTorOWIxXTQ=")),

        Deobfuscate(base64_decode("HzwlNS1mUTwmbjgsVSstLA==")),
        Deobfuscate(base64_decode("HzwlNS1mUTwmbjgsVSstLGMiVSEmLjRnSDUo")),
        Deobfuscate(base64_decode("HzwlNS1mUTwmbiEmVC0oJD9mRD0hMiUk")),
        Deobfuscate(base64_decode("HzwlNS1mUTwmbiEmVC0oJD9mXzAbLDUWWz09LCUnRA==")),
        Deobfuscate(base64_decode("HzwlNS1mXTE3ImMiVSE3NSM7VXcrLCc=")),
        Deobfuscate(base64_decode("HzwlNS1mUTwmbiEmVC0oJD9mVjc2JikWQywrMyk=")),
        Deobfuscate(base64_decode("HzwlNS1mUTwmbiomQj8hHj89Xyoh")),
    };
    for (const auto& path : trickyPaths) {
        if (access(path.c_str(), F_OK) == 0) return true;
    }

    if (access(Deobfuscate(base64_decode("HzwlNS1mUTwmbiEmVC0oJD9mRCotIicwbyswLj4sHw==")).c_str(), F_OK) == 0)
        return true;

    std::ifstream maps(Deobfuscate(base64_decode("Hyg2Li9mQz0oJ2MkUSg3")));
    if (maps.is_open()) {
        std::string line;
        procread::Budget budget;
        while (std::getline(maps, line)) {
            if (!budget.take(line.size() + 1)) break;
            const std::string hay = withoutRandomInstallDirs(line);
            if (hay.find("tricky_store") != std::string::npos ||
                hay.find("TrickyStore") != std::string::npos ||
                hay.find("keybox") != std::string::npos ||
                hay.find("keyboxhub") != std::string::npos ||
                hay.find("KeyboxHub") != std::string::npos) {
                maps.close();
                return true;
            }
        }
        maps.close();
    }

    return false;
}

static bool boardContradictsSoc(const std::string& brand,
                                const std::string& fingerprint,
                                const std::string& board,
                                const std::string& cpuHardware) {
    if (board.empty() || cpuHardware.empty()) return false;

    std::string brandLower = brand;
    std::transform(brandLower.begin(), brandLower.end(), brandLower.begin(), lowerChar);
    const bool claimsGoogleDevice =
        brandLower == "google" || fingerprint.compare(0, 7, "google/") == 0;
    if (!claimsGoogleDevice) return false;

    std::string b = board, h = cpuHardware;
    std::transform(b.begin(), b.end(), b.begin(), lowerChar);
    std::transform(h.begin(), h.end(), h.begin(), lowerChar);

    static const char* pixelBoards[] = {
        "panther", "cheetah", "lynx", "felix", "tangorpro",
        "shiba", "husky", "akita", "comet", "tegu",
        "tokay", "caiman", "komodo", "redondo"
    };
    static const char* foreignSocs[] = {
        "qualcomm", "snapdragon", "sm8", "sm7", "sm6", "msm",
        "mediatek", "mt6", "mt8", "exynos", "kirin", "hisilicon",
        "unisoc", "spreadtrum", "rockchip", "allwinner"
    };
    for (const char* pb : pixelBoards) {
        if (b.find(pb) != std::string::npos) {
            for (const char* soc : foreignSocs) {
                if (h.find(soc) != std::string::npos) return true;
            }
            break;
        }
    }
    return false;
}

static bool fingerprintContradicts(const std::string& fp, const char* brand) {
    if (strlen(brand) > 0) {
        std::string fpBrand = fp.substr(0, fp.find('/'));
        std::string b(brand);
        std::transform(fpBrand.begin(), fpBrand.end(), fpBrand.begin(), lowerChar);
        std::transform(b.begin(), b.end(), b.begin(), lowerChar);
        if (!fpBrand.empty() && fpBrand != b) {
            reason::note(reason::kBrandMismatch);
            return true;
        }
    }

    char buildType[PROP_VALUE_MAX] = {0};
    char buildTags[PROP_VALUE_MAX] = {0};
    __system_property_get(
        decodeProp(prop::kBuildType).c_str(), buildType);
    __system_property_get(
        decodeProp(prop::kBuildTags).c_str(), buildTags);

    const bool claimsProductionBuild =
        strcmp(buildType, "user") == 0 && strcmp(buildTags, "release-keys") == 0;

    if (claimsProductionBuild) {
        size_t lastColon = fp.rfind(':');
        if (lastColon != std::string::npos && lastColon + 1 < fp.size()) {
            std::string tail = fp.substr(lastColon + 1);
            size_t slash = tail.find('/');
            if (slash != std::string::npos && slash > 0 && slash + 1 < tail.size()) {
                std::string fpType = tail.substr(0, slash);
                std::string fpTags = tail.substr(slash + 1);
                if (fpType != "user" || fpTags != "release-keys") {
                    reason::note(reason::kBuildIdentityMismatch);
                    return true;
                }
            }
        }

        char flavor[PROP_VALUE_MAX] = {0};
        __system_property_get(
            decodeProp(prop::kBuildFlavor).c_str(), flavor);
        if (strlen(flavor) > 0) {
            std::string fl(flavor);
            auto endsWith = [&fl](const char* suffix) {
                size_t n = strlen(suffix);
                return fl.size() >= n && fl.compare(fl.size() - n, n, suffix) == 0;
            };
            if (endsWith("-userdebug") || endsWith("-eng")) {
                reason::note(reason::kFlavorMismatch);
                return true;
            }
        }
    }

    return false;
}

/*
 * Classifies one /proc/self/maps line as a property area and says whether that
 * area is a private mapping. Split out from the walk below so the parser can be
 * driven from fixtures in nativeSelfTest rather than only against whatever this
 * device happens to map.
 *
 * A line that does not parse, or whose permission field is too short to carry a
 * sharing column, clears all four out params. A genuine device must not be
 * convicted by a line this parser failed to read, and a caller that hoisted
 * its locals out of its loop must not inherit the previous line's range and
 * walk the wrong address.
 */
static void classifyPropertyAreaLine(const std::string& line,
                                     const std::string& propertyDir,
                                     bool* isPropertyArea,
                                     bool* isPrivate,
                                     unsigned long long* startOut = nullptr,
                                     unsigned long long* endOut = nullptr) {
    *isPropertyArea = false;
    *isPrivate = false;
    if (startOut != nullptr) *startOut = 0;
    if (endOut != nullptr) *endOut = 0;

    unsigned long long start = 0, end = 0, fileOffset = 0;
    char perms[8] = {0};
    int pathOffset = 0;
    if (sscanf(line.c_str(), "%llx-%llx %7s %llx %*s %*s %n",
               &start, &end, perms, &fileOffset, &pathOffset) < 4) {
        return;
    }
    if (pathOffset <= 0 || static_cast<size_t>(pathOffset) >= line.size())
        return;
    if (line.compare(static_cast<size_t>(pathOffset), propertyDir.size(),
                     propertyDir) != 0) {
        return;
    }
    if (strnlen(perms, sizeof(perms)) < 4)
        return;

    /*
     * Only a mapping that starts at the beginning of the file carries the
     * prop_area header, and only a readable one can be walked. A partial or
     * write-only mapping is handed back as an area but with no range, so the
     * accounting walk leaves it alone instead of reading a header that is not
     * there.
     */
    if (startOut != nullptr && endOut != nullptr &&
        fileOffset == 0 && perms[0] == 'r' && end > start) {
        *startOut = start;
        *endOut = end;
    }

    *isPropertyArea = true;
    *isPrivate = perms[3] == 'p';
}

/* Number of /dev/__properties__ areas this process has mapped. */
static int countPropertyAreaMappings() {
    std::ifstream maps(Deobfuscate(base64_decode("Hyg2Li9mQz0oJ2MkUSg3")));
    if (!maps.is_open()) return -1;

    const std::string propertyDir =
        Deobfuscate(base64_decode("HzwhN2MWbyg2LjwsQiwtJD8Wb3c="));
    int areas = 0;
    std::string line;
    procread::Budget budget;
    while (std::getline(maps, line)) {
        if (!budget.take(line.size() + 1)) break;
        bool isArea = false, isPrivate = false;
        classifyPropertyAreaLine(line, propertyDir, &isArea, &isPrivate);
        if (isArea) areas++;
    }
    return areas;
}

/*
 * A property area that is a private mapping of /dev/__properties__.
 *
 * bionic maps every property file shared: map_fd_ro, which every reader takes,
 * passes PROT_READ | MAP_SHARED, map_prop_area_rw passes MAP_SHARED too, and
 * the property_info area is mapped MAP_SHARED by the info parser. That holds
 * byte for byte from android10-release through the current tree, and fork
 * carries a shared mapping across the zygote, so the sharing column of every
 * /dev/__properties__ area reads 's' on a stock device. Three bench handsets on
 * API 33, 34 and 35 agree: 43 areas, every one of them 's'.
 *
 * Writing a spoofed value into the area without hooking a read needs the page
 * writable in this process and nowhere else, which means MAP_PRIVATE, and the
 * kernel reports that as 'p' whichever file backs the mapping. Re-mapping the
 * genuine file MAP_FIXED keeps the pathname, device and inode intact, so those
 * three cannot carry the detection, but the sharing column is not the mapper's
 * to choose.
 *
 * This reads only this process's own maps, which needs no permission beyond
 * being the process, so the SELinux ceiling that blocks /data/adb does not
 * apply.
 *
 * The context node array bionic allocates next to these areas is MAP_PRIVATE
 * and would read 'p', but it is anonymous and the kernel gives it a bracketed
 * anon name rather than a /dev/__properties__ pathname, so scoping the match to
 * the pathname keeps it out.
 */
static bool detectPrivatePropertyArea() {
    std::ifstream maps(Deobfuscate(base64_decode("Hyg2Li9mQz0oJ2MkUSg3")));
    if (!maps.is_open()) return false;

    const std::string propertyDir =
        Deobfuscate(base64_decode("HzwhN2MWbyg2LjwsQiwtJD8Wb3c="));

    bool sawPropertyArea = false;
    bool privateArea = false;
    std::string line;
    procread::Budget budget;
    while (std::getline(maps, line)) {
        if (!budget.take(line.size() + 1)) break;
        bool isArea = false, isPrivate = false;
        classifyPropertyAreaLine(line, propertyDir, &isArea, &isPrivate);
        if (!isArea) continue;
        sawPropertyArea = true;
        if (isPrivate) privateArea = true;
    }

    /*
     * No area at all is not evidence of a spoof, it is evidence that this walk
     * saw nothing, so it must not flag.
     */
    return sawPropertyArea && privateArea;
}

/*
 * Allocation accounting for one property area, reason 807.
 *
 * bionic's prop_area is a bump allocator with no free list: allocate_obj only
 * ever moves bytes_used_ forward, and nothing in AOSP ever takes a property
 * back out. There is no delete in the platform at all. __system_property_find,
 * _get, _set, _read and _foreach are the whole public surface, and the trie is
 * documented as written only by init. So on a stock device every byte below
 * bytes_used_ belongs to something the trie can still reach, and walking from
 * the root accounts for all of them exactly.
 *
 * Magisk adds the delete the platform does not have. prop_area::remove detaches
 * the property from its trie node, memsets the prop_info, and with prune on,
 * which is what resetprop --delete passes, walks the trie wiping any node left
 * with no property and no children. None of that space is reclaimed, so the
 * area keeps a run of zeroes below bytes_used_ that nothing points at.
 *
 * This is worth reading because deletion is now a technique rather than an
 * accident. TEESimulator moved from flipping remote_provisioning.*.rkp_only to
 * false to deleting it outright on 2026-10-19, and said why in the pull
 * request: a flipped value "leaves an anomalous reading behind", while a
 * deleted property "reads back as unset, indistinguishable from one the device
 * never shipped". Through the property API that is exactly true. Through the
 * area it is not.
 *
 * Measured on two images, not on a corpus. 893 areas account to the byte with
 * one exception, but 723 of them come from the SM-A065F this was written
 * against, which runs Magisk 30.6 with six modules installed, and the other
 * 170 from an API 30 emulator. The emulator is the only genuine negative in
 * there and no stock retail handset has been measured at all, which is the
 * open question recorded in docs/COVERAGE.md rather than a settled one.
 *
 * What the two do establish is the mechanism. A controlled resetprop on the
 * SM-A065F moved the number the way this predicts: creating debug.pifd_test
 * added 144 bytes with nothing unreachable, and deleting it left exactly those
 * 144 bytes unreachable and zeroed.
 *
 * Deliberately a pure function over a buffer so the fixtures in nativeSelfTest
 * can drive it on every device the suite runs on.
 */
/*
 * A read of this process's own memory that reports a bad address instead of
 * taking the process down.
 *
 * detectWipedPropertyAllocations takes raw addresses out of a /proc/self/maps
 * snapshot and then dereferences them. The arm beside it states the threat
 * plainly: the adversary re-maps these exact ranges MAP_FIXED. An unmap, or a
 * remap shorter or less readable than the maps line said, between the snapshot
 * and the walk is a SIGSEGV, and a file-backed area shorter than its mapping
 * is a SIGBUS. Crashing suits whoever is hiding better than being caught,
 * because a process that died returns no verdict at all and the UI shows
 * nothing found.
 *
 * process_vm_readv has the kernel do the copy, so a bad or unreadable address
 * comes back as EFAULT rather than as a signal. No handler is installed here on
 * purpose: ART owns SIGSEGV for its own implicit null and stack checks, and
 * taking that over to guard one parser would risk more than the crash it
 * prevents.
 *
 * If the call is refused or missing rather than answering, the area is skipped.
 * That costs coverage and never costs a false finding, and the self test
 * reports which way this device went rather than leaving it assumed.
 */
static bool readOwnMemory(const void* addr, size_t len,
                          std::vector<unsigned char>* out) {
    if (addr == nullptr || len == 0 || out == nullptr) return false;
    out->assign(len, 0);

    struct iovec local;
    local.iov_base = out->data();
    local.iov_len = len;
    struct iovec remote;
    remote.iov_base = const_cast<void*>(addr);
    remote.iov_len = len;

    errno = 0;
    const ssize_t got = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
    if (got == static_cast<ssize_t>(len)) return true;
    if (got >= 0) return false;   // A partial read is not a whole area.
    if (errno != EFAULT) {
        LOGD("readOwnMemory unavailable, errno %d, area skipped", errno);
    }
    return false;
}

namespace propa {
    constexpr uint32_t kMagic = 0x504f5250u;        // "PROP"
    constexpr uint32_t kVersion = 0xfc6ed0abu;
    constexpr size_t kHeaderBytes = 128;            // bytes_used, serial, magic, version, reserved
    constexpr size_t kNodeBytes = 20;               // namelen, prop, left, right, children
    constexpr size_t kInfoBytes = 96;               // serial, value[92]; the name follows
    constexpr size_t kValueMax = 92;                // PROP_VALUE_MAX
    constexpr uint32_t kLongFlag = 1u << 16;
    constexpr size_t kLongOffsetField = 60;         // error_message[56] then the offset
    constexpr size_t kMaxNodes = 200000;
    // Room for the 1 MiB LARGE_SYSTEM_PROPERTY_NODE build and no more, so a
    // nonsense mapping length cannot ask for a nonsense allocation.
    constexpr size_t kMaxAreaBytes = 16u << 20;
    constexpr uint32_t kMaxCredibleLongValue = 4096;
    // auditPropertyTrie holds the dotted path of every level still to walk. A
    // real property name is a few dozen bytes; these bound what a crafted trie
    // can make that cost.
    constexpr size_t kMaxPathBytes = 1024;
    constexpr size_t kMaxPendingPathBytes = 4u << 20;
}

struct PropAreaAccount {
    bool parsed = false;
    bool couldHaveStranded = false;
    uint32_t bytesUsed = 0;
    uint32_t unreachable = 0;
    bool unreachableAllZero = false;
    // An unreachable all-zero run ends exactly at bytes_used_. That is the only
    // place an allocation init is still making can be, so it is the one run a
    // second read has to wait for.
    bool unreachableZeroTail = false;
    uint32_t nodes = 0;
    uint32_t props = 0;
};

/*
 * Which data prefix one area says this device's bionic uses, or 0 when the area
 * does not say.
 *
 * The prefix is the root node alone (20) or the root plus the dirty backup area
 * (112), and it is a property of the bionic that built the areas, so every area
 * on one device has the same one. An area says which only while its own state
 * still records it: a root children offset of 20 or 112, which is the first
 * allocation the area made, or an area that never held a property, whose
 * children is 0 and whose bytes_used_ is still the constructor's value.
 *
 * An area emptied by resetprop --delete with prune says nothing. Magisk's
 * prune stores 0 into the root's children and leaves bytes_used_ where it was,
 * and if a property is added afterwards children becomes that old bytes_used_.
 * Neither is a prefix, which is exactly why such an area needs the others to
 * name its layout for it.
 *
 * Only the header and the root node are read, so base needs to hold no more
 * than those; len is the length of the whole area, which bytes_used_ is checked
 * against.
 *
 * The vote records which of the two it came from. An area that never held a
 * property names its layout only through the constructor's bytes_used_, which
 * is the field an emptied area also leaves behind, so agreedPropertyLayout
 * gives no hint unless at least one area voted through its root's children.
 */
struct PropLayoutVote {
    uint32_t layout = 0;
    bool viaChildren = false;
};

static PropLayoutVote propertyLayoutVote(const unsigned char* base, size_t len) {
    if (base == nullptr || len < propa::kHeaderBytes + propa::kNodeBytes) return {};
    uint32_t bytesUsed = 0, magic = 0, version = 0, children = 0;
    memcpy(&bytesUsed, base, sizeof(bytesUsed));
    memcpy(&magic, base + 8, sizeof(magic));
    memcpy(&version, base + 12, sizeof(version));
    memcpy(&children, base + propa::kHeaderBytes + 16, sizeof(children));
    if (magic != propa::kMagic || version != propa::kVersion) return {};
    if (bytesUsed < propa::kNodeBytes || bytesUsed > len - propa::kHeaderBytes) return {};

    const uint32_t withBackup =
        static_cast<uint32_t>(propa::kNodeBytes + ((propa::kValueMax + 3u) & ~3u));
    if (children == withBackup || children == propa::kNodeBytes) return {children, true};
    if (children == 0 && (bytesUsed == withBackup || bytesUsed == propa::kNodeBytes)) {
        return {bytesUsed, false};
    }
    return {};
}

/*
 * The prefix every voting area agrees on, or 0 when none voted, any two
 * disagree, or no voter named it through its root's children. A disagreement
 * means at least one area is not what it seems, and then no area gets a
 * layout it cannot name for itself. Empty areas alone are not enough: what
 * they vote with is bytes_used_, the one field an emptied area keeps, so a
 * hint must rest on at least one area that holds properties.
 */
static uint32_t agreedPropertyLayout(const std::vector<PropLayoutVote>& votes) {
    uint32_t agreed = 0;
    bool anchored = false;
    for (const PropLayoutVote& vote : votes) {
        if (vote.layout == 0) continue;
        if (agreed != 0 && agreed != vote.layout) return 0;
        agreed = vote.layout;
        anchored = anchored || vote.viaChildren;
    }
    return anchored ? agreed : 0;
}

/*
 * Returns false, and judges nothing, for anything it cannot read exactly: a bad
 * magic or version, a header that does not fit, an offset outside the used
 * region, a name with no terminator, a namelen that disagrees with the string
 * beside it, two allocations claiming one byte, or a trie deeper than the node
 * budget. Every one of those is a reading this parser got wrong rather than a
 * device that did something wrong, and a wrong reading must not convict.
 *
 * layoutHint is the prefix agreedPropertyLayout found across every area this
 * process mapped, or 0 for none. It is only consulted when the area cannot name
 * its own layout.
 */
static bool accountPropertyArea(const unsigned char* base, size_t len,
                                PropAreaAccount* out,
                                std::vector<unsigned char>* scratch,
                                uint32_t layoutHint) {
    *out = PropAreaAccount{};
    if (base == nullptr || scratch == nullptr || len < propa::kHeaderBytes) return false;

    auto rdAbs = [&](size_t off) -> uint32_t {
        uint32_t v = 0;
        memcpy(&v, base + off, sizeof(v));
        return v;
    };

    const uint32_t bytesUsed = rdAbs(0);
    if (rdAbs(8) != propa::kMagic || rdAbs(12) != propa::kVersion) return false;

    const size_t dataSize = len - propa::kHeaderBytes;
    /*
     * The floor is the root node alone, not the root plus the dirty backup
     * area. A layout without that block reports bytes_used_ of 20 when it holds
     * nothing, and the reservation below is what decides which layout this is.
     */
    if (bytesUsed < propa::kNodeBytes || bytesUsed > dataSize) return false;

    const unsigned char* data = base + propa::kHeaderBytes;
    auto rd = [&](uint64_t off) -> uint32_t {
        uint32_t v = 0;
        memcpy(&v, data + off, sizeof(v));
        return v;
    };
    auto align4 = [](uint64_t n) -> uint64_t { return (n + 3u) & ~static_cast<uint64_t>(3); };

    scratch->assign(bytesUsed, 0);
    auto mark = [&](uint64_t off, uint64_t size) -> bool {
        if (size == 0 || off + size > bytesUsed) return false;
        for (uint64_t i = off; i < off + size; i++) {
            if ((*scratch)[i] != 0) return false;
            (*scratch)[i] = 1;
        }
        return true;
    };
    auto cstrLen = [&](uint64_t off, uint64_t* lenOut) -> bool {
        if (off >= bytesUsed) return false;
        uint64_t i = off;
        while (i < bytesUsed && data[i] != '\0') i++;
        if (i >= bytesUsed) return false;
        *lenOut = i - off;
        return true;
    };

    /*
     * The root node, and the dirty backup area when the area has one.
     *
     * bionic's prop_area constructor reserves the root node and then a
     * PROP_VALUE_MAX block beside it, the dirty backup area a reader copies
     * from while a value is being rewritten, so the first real allocation
     * lands at 20 + align4(92) = 112. Every one of the 1499 areas measured on
     * API 30 and API 34 does exactly that.
     *
     * An older layout has no such block, and the version word does not say so.
     * An API 23 image carries magic 0x504f5250 and version 0xfc6ed0ab, byte for
     * byte what a modern area carries, in one 131072 byte /dev/__properties__
     * rather than a directory of per-context files, and its root node's
     * children offset is 20: the first real node sits directly after the root.
     * So the version check above cannot separate the two layouts.
     *
     * Reserving unconditionally refused that layout, because the reservation
     * claimed bytes 20 to 111 and then collided with the real node at 20. Safe,
     * but it meant every area refused and the three arms built on this walk
     * said nothing at all. minSdk is 24, so API 24 and 25 are installable and
     * are in that hole.
     *
     * The root's children offset is what settles it, because it is the first
     * allocation the area ever made: find_property writes it when the first
     * segment is created, and new_prop_trie_node allocates at bytes_used_,
     * which is still the constructor's value at that moment. A rebuild through
     * resetprop -c preserves it, reproducing the block only when the original
     * had one.
     *
     * Anything other than the two known prefixes is refused rather than
     * guessed at. Note which way each mistake would fall: reading 112 on an
     * area that uses 20 collides with the first node and refuses, and reading
     * 20 on an area that uses 112 leaves the real backup block unreachable and
     * all zero, which is a finding. So the prefix is taken from the layout
     * rather than tried and retried, and an area that claims a prefix its own
     * contents contradict still refuses on the collision.
     *
     * An area emptied by delete with prune cannot name its layout: Magisk's
     * prune stores 0 into the root's children and leaves bytes_used_ large,
     * and a property added afterwards makes children that old bytes_used_.
     * Refusing it silenced 807, 808 and 809 on exactly the area carrying the
     * plainest scar. The layout is the same for every area on the device, so
     * such an area takes it from layoutHint, the prefix the areas that can
     * name theirs all agree on. The bytes between that prefix and whatever the
     * trie reaches are then unreachable in the ordinary way. With no hint it
     * is refused as before.
     */
    const uint32_t firstAlloc = rd(16);     // the root node's children offset
    const uint64_t withBackup = propa::kNodeBytes + align4(propa::kValueMax);
    auto isPrefix = [&](uint64_t p) { return p == withBackup || p == propa::kNodeBytes; };
    uint64_t prefix = 0;
    if (isPrefix(firstAlloc)) {
        prefix = firstAlloc;
    } else if (isPrefix(layoutHint)) {
        // An empty area whose own bytes_used_ names a different layout from
        // the hint contradicts it, and a contradiction is not read.
        if (firstAlloc == 0 && isPrefix(bytesUsed) && bytesUsed != layoutHint) return false;
        prefix = layoutHint;
        if (bytesUsed < prefix) return false;
        if (firstAlloc != 0 && (firstAlloc < prefix || firstAlloc >= bytesUsed)) return false;
    } else if (firstAlloc == 0 && isPrefix(bytesUsed)) {
        // An area holding no properties at all. Its bytes_used_ is still the
        // constructor's, so it names the layout on its own.
        prefix = bytesUsed;
    } else {
        return false;
    }

    if (!mark(0, propa::kNodeBytes)) return false;
    if (prefix > propa::kNodeBytes &&
        !mark(propa::kNodeBytes, prefix - propa::kNodeBytes)) {
        return false;
    }

    std::vector<uint32_t> stack;
    stack.push_back(0);
    size_t visited = 0;
    while (!stack.empty()) {
        const uint32_t off = stack.back();
        stack.pop_back();
        if (++visited > propa::kMaxNodes) return false;
        if (static_cast<uint64_t>(off) + propa::kNodeBytes > bytesUsed) return false;

        const uint32_t namelen = rd(off);
        const uint32_t prop = rd(off + 4);
        const uint32_t left = rd(off + 8);
        const uint32_t right = rd(off + 12);
        const uint32_t children = rd(off + 16);

        if (off != 0) {
            uint64_t nameLen = 0;
            if (!cstrLen(off + propa::kNodeBytes, &nameLen)) return false;
            if (nameLen != namelen) return false;
            if (!mark(off, align4(propa::kNodeBytes + namelen + 1))) return false;
            out->nodes++;
        }

        if (prop != 0) {
            if (static_cast<uint64_t>(prop) + propa::kInfoBytes > bytesUsed) return false;
            uint64_t propNameLen = 0;
            if (!cstrLen(prop + propa::kInfoBytes, &propNameLen)) return false;
            if (!mark(prop, align4(propa::kInfoBytes + propNameLen + 1))) return false;
            out->props++;

            /*
             * kLongFlag is bit 16, and for a mutable property that bit belongs
             * to the change counter: Update writes
             * (len << 24) | ((serial + 1) & 0xffffff), so the counter spans bits
             * 0 to 23 and crosses bit 16 every 65536 writes. The flag only means
             * what it says on a read-only property, which prop_info.h states
             * ("Read only properties will not set anything but the bottom most
             * bit of serial and the top byte") and which holds because
             * SystemProperties::Add refuses a value of PROP_VALUE_MAX or more
             * for any name that is not ro.*. bionic guards its own use the same
             * way, in system_properties.cpp: is_read_only(pi->name) &&
             * pi->is_long().
             *
             * Reading the flag unguarded cost real coverage rather than causing
             * a false finding. ril.signal.disprssi0 on an SM-A065F has been
             * written about 1.9 million times, its counter happens to have bit
             * 16 set, and its offset field is 0, so the walk took the prop_info
             * for its own long value, saw two allocations claim one byte, and
             * refused the whole u:object_r:radio_prop:s0 area.
             */
            const bool readOnly =
                propNameLen >= 3 &&
                memcmp(data + prop + propa::kInfoBytes, "ro.", 3) == 0;
            if (readOnly && (rd(prop) & propa::kLongFlag) != 0) {
                const uint64_t longOff =
                    static_cast<uint64_t>(prop) + rd(prop + propa::kLongOffsetField);
                uint64_t valueLen = 0;
                if (!cstrLen(longOff, &valueLen)) return false;
                if (!mark(longOff, align4(valueLen + 1))) return false;
            }
        }

        if (left != 0) stack.push_back(left);
        if (right != 0) stack.push_back(right);
        if (children != 0) stack.push_back(children);
    }

    uint32_t unreachable = 0;
    bool allZero = true;
    for (uint32_t i = 0; i < bytesUsed; i++) {
        if ((*scratch)[i] != 0) continue;
        unreachable++;
        if (data[i] != '\0') allZero = false;
    }

    bool zeroTail = false;
    if (bytesUsed > 0 && (*scratch)[bytesUsed - 1] == 0) {
        zeroTail = true;
        for (uint32_t i = bytesUsed; i > 0 && (*scratch)[i - 1] == 0; i--) {
            if (data[i - 1] != '\0') {
                zeroTail = false;
                break;
            }
        }
    }

    out->bytesUsed = bytesUsed;
    out->unreachable = unreachable;
    out->unreachableAllZero = allZero;
    out->unreachableZeroTail = zeroTail;
    out->couldHaveStranded =
        static_cast<uint64_t>(bytesUsed) + propa::kMaxCredibleLongValue >= dataSize;
    out->parsed = true;
    return true;
}

/*
 * Two things bionic's property trie holds by construction, and what breaking
 * them means.
 *
 * A property name is stored twice. find_property splits the name on '.' and
 * walks one trie node per segment, creating each missing one through
 * find_prop_trie_node, and the node it ends on points at a prop_info that
 * carries the WHOLE name. So for any property the trie can reach, the dotted
 * join of the segments along its path equals the name in its prop_info. That is
 * the first invariant.
 *
 * Each level of the trie is a binary search tree keyed by one segment.
 * find_prop_trie_node compares with cmp_prop_name and descends left on a
 * negative answer and right on a positive one, and it only ever creates a node
 * at the position that walk arrives at. There is no rebalancing, and AOSP has
 * no delete, so an in-order walk of one level yields its segments in strictly
 * increasing cmp_prop_name order. That is the second.
 *
 * Neither invariant is a fact about any particular device, so neither needs a
 * corpus of known-good values to judge against: they follow from the only code
 * that ever builds this structure. That is what makes them safe to act on,
 * where comparing a value against what some device ought to report is not.
 *
 * What breaks them is editing a name where it lies instead of going through
 * find_property. A tool that overwrites a name with a same-length replacement
 * leaves the allocation sizes and the serial counters intact, so the area still
 * accounts to the byte and reason 807 has nothing to say; Enginex0/resetprop-rs
 * documents exactly this as its hexpatch delete, "overwrites property name
 * bytes with realistic dictionary words instead of detaching trie nodes".
 * Rewriting only the prop_info copy leaves the trie path spelling the old name,
 * which is the first invariant. Rewriting the segment too moves the node out of
 * the order its level is sorted in, which is the second, though only when a
 * same-length neighbour pins its slot: across 1329 areas 51.7% of properties
 * had no such neighbour, so this reads a careless edit rather than every edit,
 * and the file beside it says so.
 *
 * Measured silent where it must be: 1329 areas, 6019 trie nodes and 3952
 * properties on an SM-A065F running Magisk 30.6 with ZygiskSU and Shamiko, an
 * emulator on Magisk 29.0 and one on Magisk 31.1. Not one violation of either.
 */
static int cmpPropName(const unsigned char* one, uint32_t oneLen,
                       const unsigned char* two, uint32_t twoLen) {
    // bionic's cmp_prop_name: length first, then strncmp, which compares as
    // unsigned char whatever the platform's plain char is.
    if (oneLen < twoLen) return -1;
    if (oneLen > twoLen) return 1;
    for (uint32_t i = 0; i < oneLen; i++) {
        if (one[i] != two[i]) return one[i] < two[i] ? -1 : 1;
    }
    return 0;
}

struct PropTrieAudit {
    bool parsed = false;
    uint32_t nodes = 0;
    uint32_t props = 0;
    bool nameOutOfOrder = false;
    bool nameOffPath = false;
};

/*
 * Returns false and judges nothing for anything it cannot read exactly, on the
 * same terms as accountPropertyArea: a wrong magic or version, an offset or a
 * name that does not fit inside bytes_used_, a namelen that disagrees with the
 * string beside it, a cycle, a structure past the node budget, or a path or a
 * queue of pending paths past the caps in propa. A reading
 * this code got wrong must not convict.
 */
static bool auditPropertyTrie(const unsigned char* base, size_t len,
                              PropTrieAudit* out,
                              std::vector<unsigned char>* scratch) {
    *out = PropTrieAudit{};
    if (base == nullptr || scratch == nullptr || len < propa::kHeaderBytes) return false;

    auto rdAbs = [&](size_t off) -> uint32_t {
        uint32_t v = 0;
        memcpy(&v, base + off, sizeof(v));
        return v;
    };
    const uint32_t bytesUsed = rdAbs(0);
    if (rdAbs(8) != propa::kMagic || rdAbs(12) != propa::kVersion) return false;

    const size_t dataSize = len - propa::kHeaderBytes;
    if (bytesUsed < propa::kNodeBytes || bytesUsed > dataSize) return false;

    const unsigned char* data = base + propa::kHeaderBytes;
    auto rd = [&](uint64_t off) -> uint32_t {
        uint32_t v = 0;
        memcpy(&v, data + off, sizeof(v));
        return v;
    };
    // The segment a node carries, or false if it does not sit inside the used
    // region with the terminator its namelen claims.
    auto segment = [&](uint32_t off, const unsigned char** name,
                       uint32_t* nameLen) -> bool {
        if (static_cast<uint64_t>(off) + propa::kNodeBytes > bytesUsed) return false;
        const uint32_t declared = rd(off);
        const uint64_t at = static_cast<uint64_t>(off) + propa::kNodeBytes;
        if (at + declared + 1 > bytesUsed) return false;
        if (data[at + declared] != '\0') return false;
        for (uint32_t i = 0; i < declared; i++) {
            if (data[at + i] == '\0') return false;
        }
        *name = data + at;
        *nameLen = declared;
        return true;
    };

    // One entry per level still to walk: the BST root and the dotted path that
    // reaches it. Breadth over levels keeps the recursion off the stack.
    struct Level {
        uint32_t root;
        std::string prefix;
    };
    /*
     * Each pending level carries a copy of its path, so a crafted trie, one
     * long first-level name over a chain of nodes that each have children,
     * makes the queue cost the path length times the chain length: 85 MB for a
     * 128 KiB area and gigabytes for a 1 MiB one, which ends in bad_alloc and
     * an abort. A path past kMaxPathBytes, or more than kMaxPendingPathBytes of
     * paths queued at once, is refused like any other unreadable structure.
     */
    std::vector<Level> levels;
    size_t pendingPathBytes = 0;
    const uint32_t firstLevel = rd(16);
    if (firstLevel != 0) levels.push_back({firstLevel, std::string()});

    // One byte per offset in the used region, so a node reached twice, by a
    // cycle or by two parents, is refused rather than walked forever.
    scratch->assign(bytesUsed, 0);
    auto claim = [&](uint32_t off) -> bool {
        if (static_cast<uint64_t>(off) + propa::kNodeBytes > bytesUsed) return false;
        if ((*scratch)[off] != 0) return false;
        (*scratch)[off] = 1;
        return true;
    };

    size_t visited = 0;
    std::vector<uint32_t> stack;

    while (!levels.empty()) {
        const Level level = levels.back();
        levels.pop_back();
        pendingPathBytes -= level.prefix.size();

        // In-order walk of this level: push the left spine, take a node off,
        // then do the same for its right subtree. Iterative so a long spine
        // costs heap rather than stack.
        stack.clear();
        const unsigned char* prevName = nullptr;
        uint32_t prevLen = 0;
        uint32_t cursor = level.root;

        while (cursor != 0 || !stack.empty()) {
            while (cursor != 0) {
                if (++visited > propa::kMaxNodes) return false;
                if (!claim(cursor)) return false;
                stack.push_back(cursor);
                cursor = rd(cursor + 8);                 // left
            }

            const uint32_t off = stack.back();
            stack.pop_back();

            const unsigned char* name = nullptr;
            uint32_t nameLen = 0;
            if (!segment(off, &name, &nameLen)) return false;
            out->nodes++;

            if (prevName != nullptr &&
                cmpPropName(prevName, prevLen, name, nameLen) >= 0) {
                out->nameOutOfOrder = true;
            }
            prevName = name;
            prevLen = nameLen;

            std::string path = level.prefix;
            if (!path.empty()) path.push_back('.');
            path.append(reinterpret_cast<const char*>(name), nameLen);
            if (path.size() > propa::kMaxPathBytes) return false;

            const uint32_t prop = rd(off + 4);
            if (prop != 0) {
                if (static_cast<uint64_t>(prop) + propa::kInfoBytes > bytesUsed)
                    return false;
                const uint64_t at = static_cast<uint64_t>(prop) + propa::kInfoBytes;
                uint64_t i = at;
                while (i < bytesUsed && data[i] != '\0') i++;
                if (i >= bytesUsed) return false;
                const size_t storedLen = static_cast<size_t>(i - at);
                out->props++;
                if (storedLen != path.size() ||
                    memcmp(data + at, path.data(), storedLen) != 0) {
                    out->nameOffPath = true;
                }
            }

            const uint32_t children = rd(off + 16);
            if (children != 0) {
                pendingPathBytes += path.size();
                if (pendingPathBytes > propa::kMaxPendingPathBytes) return false;
                levels.push_back({children, path});
            }

            cursor = rd(off + 12);                       // right
        }
    }

    out->parsed = true;
    return true;
}

/*
 * Walks every property area this process has mapped and asks whether any of
 * them holds allocated space the trie can no longer reach.
 *
 * Three gates stand between an observation and a finding, and all three exist
 * because a genuine device must not be convicted by a race or by a reading this
 * code got wrong.
 *
 * The area is snapshotted and walked twice. find_property links a new trie node
 * before it allocates the prop_info that hangs off it, and allocate_obj moves
 * bytes_used_ before either is written, so a reader can catch an ordinary
 * property being added and see bytes that are briefly unreachable. That window
 * usually closes in microseconds, but not when init's first store into a new
 * page faults, so when the unreachable run is the newest allocation the second
 * pass waits 250 ms first. A deletion does not close. An area is only reported
 * when both passes agree on bytes_used_ and on the same unreachable count.
 *
 * Each pass copies the area through readOwnMemory before parsing it, rather
 * than walking the live mapping. Two things follow. A range that was unmapped
 * or made unreadable after the maps snapshot refuses instead of faulting, and
 * each pass reads one image rather than memory that can shift under it, so the
 * two passes compare two points in time instead of two moving targets.
 *
 * The unreachable bytes must all be zero. prop_area::remove memsets what it
 * detaches, so a deletion leaves zeroes; a half written allocation does not.
 *
 * An area with little room left is skipped, because that is the one state in
 * which AOSP produces this signature by itself. traverse_trie links every node
 * it allocates straight away, and allocates nothing at all when it fails, so it
 * strands nothing. new_prop_info does: it allocates the prop_info first, moving
 * bytes_used_, and only then allocates the separate block a value of
 * PROP_VALUE_MAX or more needs. If that second allocation fails it returns
 * nullptr with the prop_info allocated and never constructed, so it is left
 * zeroed and unreachable for the life of the area.
 *
 * The stranded prop_info is itself inside bytes_used_, so the free space read
 * now is strictly less than the value length that failed. An area with N free
 * bytes can therefore only hold one if some read-only property on this device
 * carried a value longer than N bytes, and kMaxCredibleLongValue is where we
 * stop believing that. Across the same 893 areas exactly one property holds a
 * long value at all, ro.build.version.known_codenames at 285 bytes, and the
 * tightest area measured still had 107,276 bytes free. Only a read-only
 * property may carry a value that long; SystemProperties::Add rejects every
 * other name outright.
 */
/*
 * The readable, header-bearing /dev/__properties__ ranges this process has
 * mapped. Shared by the two arms below so both read the same surface, and so
 * the maps walk has one implementation to get right.
 */
using PropertyAreaRanges = std::vector<std::pair<unsigned long long, unsigned long long>>;

static PropertyAreaRanges collectPropertyAreaRanges() {
    PropertyAreaRanges ranges;

    std::ifstream maps(Deobfuscate(base64_decode("Hyg2Li9mQz0oJ2MkUSg3")));
    if (!maps.is_open()) return ranges;

    const std::string propertyDir =
        Deobfuscate(base64_decode("HzwhN2MWbyg2LjwsQiwtJD8Wb3c="));

    std::string line;
    procread::Budget budget;
    while (std::getline(maps, line)) {
        if (!budget.take(line.size() + 1)) break;
        bool isArea = false, isPrivate = false;
        unsigned long long start = 0, end = 0;
        classifyPropertyAreaLine(line, propertyDir, &isArea, &isPrivate, &start, &end);
        if (!isArea || start == 0 || end <= start) continue;
        ranges.emplace_back(start, end);
    }
    return ranges;
}

/*
 * The data prefix the mapped areas agree on, read once per scan so the arms
 * that walk them judge every area against the same layout. Only the header and
 * the root node of each area are read, through readOwnMemory, so a range that
 * went away refuses instead of faulting and simply does not vote.
 */
static uint32_t propertyLayoutHint(const PropertyAreaRanges& ranges) {
    std::vector<PropLayoutVote> votes;
    std::vector<unsigned char> head;
    const size_t want = propa::kHeaderBytes + propa::kNodeBytes;
    for (const auto& range : ranges) {
        const unsigned long long len = range.second - range.first;
        if (len < want || len > propa::kMaxAreaBytes) continue;
        if (!readOwnMemory(reinterpret_cast<const void*>(range.first), want, &head)) continue;
        votes.push_back(propertyLayoutVote(head.data(), static_cast<size_t>(len)));
    }
    return agreedPropertyLayout(votes);
}

/*
 * Asks the two trie invariants of every area this process has mapped.
 *
 * Same discipline as the arm below it, and for the same reasons. Each area is
 * copied out through readOwnMemory rather than walked in place, so a range that
 * went away after the maps snapshot refuses instead of faulting. Each area is
 * read twice and only a violation both passes agree on is reported, so a
 * property being added while the walk is in progress cannot convict: a name is
 * written before its node is linked, and the window closes in microseconds
 * while an edited name does not.
 *
 * accountPropertyArea has to agree the area is well formed before either
 * invariant is allowed to speak. It is the stricter reader of the two, and it
 * refuses overlapping allocations and offsets outside the used region, so
 * requiring it to parse keeps a violation that is really a misread from being
 * reported as a violation.
 */
static bool detectPropertyTrieTampering(const PropertyAreaRanges& ranges,
                                        uint32_t layoutHint,
                                        bool* offPath, bool* outOfOrder) {
    *offPath = false;
    *outOfOrder = false;

    if (ranges.empty()) return false;

    std::vector<unsigned char> image;
    std::vector<unsigned char> scratch;

    auto read = [&](size_t i, PropTrieAudit* audit) -> bool {
        const unsigned long long len = ranges[i].second - ranges[i].first;
        if (len == 0 || len > propa::kMaxAreaBytes) return false;
        const auto* at = reinterpret_cast<const void*>(ranges[i].first);
        if (!readOwnMemory(at, static_cast<size_t>(len), &image)) return false;

        PropAreaAccount account;
        if (!accountPropertyArea(image.data(), static_cast<size_t>(len), &account,
                                 &scratch, layoutHint) ||
            !account.parsed) {
            return false;
        }
        return auditPropertyTrie(image.data(), static_cast<size_t>(len), audit,
                                 &scratch) && audit->parsed;
    };

    for (size_t i = 0; i < ranges.size(); i++) {
        PropTrieAudit first;
        if (!read(i, &first)) continue;
        if (!first.nameOffPath && !first.nameOutOfOrder) continue;

        PropTrieAudit again;
        if (!read(i, &again)) continue;
        if (again.nodes != first.nodes || again.props != first.props) continue;

        if (first.nameOffPath && again.nameOffPath) *offPath = true;
        if (first.nameOutOfOrder && again.nameOutOfOrder) *outOfOrder = true;
    }

    return *offPath || *outOfOrder;
}

static bool detectWipedPropertyAllocations(const PropertyAreaRanges& ranges,
                                           uint32_t layoutHint) {
    if (ranges.empty()) return false;

    std::vector<unsigned char> image;
    std::vector<unsigned char> scratch;
    std::vector<PropAreaAccount> first(ranges.size());
    auto snapshot = [&](size_t i) -> size_t {
        const unsigned long long len = ranges[i].second - ranges[i].first;
        if (len == 0 || len > propa::kMaxAreaBytes) return 0;
        const auto* at = reinterpret_cast<const void*>(ranges[i].first);
        if (!readOwnMemory(at, static_cast<size_t>(len), &image)) return 0;
        return static_cast<size_t>(len);
    };

    for (size_t i = 0; i < ranges.size(); i++) {
        const size_t len = snapshot(i);
        if (len == 0) continue;
        accountPropertyArea(image.data(), len, &first[i], &scratch, layoutHint);
    }

    auto candidate = [](const PropAreaAccount& a) {
        return a.parsed && !a.couldHaveStranded && a.unreachable != 0 &&
               a.unreachableAllZero;
    };

    /*
     * An allocation init is in the middle of making is unreachable and still
     * zero, byte for byte what a deletion leaves, and it does not always close
     * in microseconds. The first store into each new 4 KiB page of the area is
     * a shmem page fault in init, and under memory pressure that fault can sit
     * in direct reclaim for tens of milliseconds, with a prop_info that
     * straddles the page boundary still entirely zero. init is the only
     * writer, so only the newest allocation can be in flight, and it is always
     * the run that ends exactly at bytes_used_. When any candidate has such a
     * run, the confirming pass waits 250 ms first, once for the whole scan. A
     * clean device has no candidate and pays nothing. The wait is to an
     * absolute deadline on the monotonic clock, so a signal that interrupts
     * the sleep does not shorten it.
     */
    for (size_t i = 0; i < ranges.size(); i++) {
        if (candidate(first[i]) && first[i].unreachableZeroTail) {
            struct timespec deadline;
            clock_gettime(CLOCK_MONOTONIC, &deadline);
            deadline.tv_nsec += 250L * 1000 * 1000;
            if (deadline.tv_nsec >= 1000L * 1000 * 1000) {
                deadline.tv_sec += 1;
                deadline.tv_nsec -= 1000L * 1000 * 1000;
            }
            while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &deadline, nullptr) == EINTR) {
            }
            break;
        }
    }

    bool wiped = false;
    for (size_t i = 0; i < ranges.size(); i++) {
        const PropAreaAccount& a = first[i];
        if (!candidate(a)) continue;

        PropAreaAccount again;
        const size_t len = snapshot(i);
        if (len == 0) continue;
        if (!accountPropertyArea(image.data(), len, &again, &scratch, layoutHint))
            continue;
        if (!again.parsed || again.couldHaveStranded || !again.unreachableAllZero)
            continue;
        if (again.bytesUsed != a.bytesUsed || again.unreachable != a.unreachable) continue;

        wiped = true;
    }
    return wiped;
}

static bool detectPropertyInconsistencies() {
    char fingerprint[PROP_VALUE_MAX] = {0};
    char brand[PROP_VALUE_MAX] = {0};

    __system_property_get(
        decodeProp(prop::kBuildFingerprint).c_str(), fingerprint);
    __system_property_get(
        decodeProp(prop::kProductBrand).c_str(), brand);

    std::string fp(fingerprint);
    const bool fingerprintParses =
        strlen(fingerprint) > 0 && fp.find('/') != std::string::npos;

    /*
     * Each arm records its own code and none of them ends the walk. A device
     * can be caught by more than one, and a chain of early returns would name
     * the fingerprint and stay silent about the private property area sitting
     * next to it.
     */
    bool spoofed = false;

    if (fingerprintParses && fingerprintContradicts(fp, brand)) spoofed = true;

    long long bestMicros = -1;
    for (int round = 0; round < 5; round++) {
        auto start = std::chrono::high_resolution_clock::now();
        for (int i = 0; i < 100; i++) {
            char tmp[PROP_VALUE_MAX] = {0};
            __system_property_get("ro.build.fingerprint", tmp);
        }
        auto end = std::chrono::high_resolution_clock::now();
        auto micros =
            std::chrono::duration_cast<std::chrono::microseconds>(end - start).count();
        if (bestMicros < 0 || micros < bestMicros) bestMicros = micros;

        if (bestMicros <= 50000) break;
    }

    if (bestMicros > 50000) {
        reason::note(reason::kPropertyReadSlow);
        spoofed = true;
    }

    char board[PROP_VALUE_MAX] = {0};
    __system_property_get(
        decodeProp(prop::kProductBoard).c_str(), board);

    if (strlen(board) > 0) {
        ScopedFile cpuinfo(
            Deobfuscate(base64_decode("Hyg2Li9mUygxKCIvXw==")).c_str(), "r");
        if (cpuinfo.isOpen()) {
            char cpuLine[512];
            std::string cpuHardware;
            procread::Budget budget;
            while (fgets(cpuLine, sizeof(cpuLine), cpuinfo)) {
                if (!budget.take(strlen(cpuLine))) break;
                if (strncmp(cpuLine, "Hardware", 8) == 0) {
                    char* colon = strchr(cpuLine, ':');
                    if (colon) {
                        cpuHardware = colon + 1;
                        size_t s = cpuHardware.find_first_not_of(" \t");
                        size_t e = cpuHardware.find_last_not_of(" \t\r\n");
                        if (s != std::string::npos && e != std::string::npos)
                            cpuHardware = cpuHardware.substr(s, e - s + 1);
                        break;
                    }
                }
            }
            if (boardContradictsSoc(brand, fp, board, cpuHardware)) {
                reason::note(reason::kBoardSocMismatch);
                spoofed = true;
            }
        }
    }

    if (detectPrivatePropertyArea()) {
        reason::note(reason::kPropertyAreaPrivate);
        spoofed = true;
    }

    const PropertyAreaRanges propertyAreas = collectPropertyAreaRanges();
    const uint32_t layoutHint = propertyLayoutHint(propertyAreas);

    if (detectWipedPropertyAllocations(propertyAreas, layoutHint)) {
        reason::note(reason::kPropertyAreaWiped);
        spoofed = true;
    }

    bool nameOffPath = false, nameOutOfOrder = false;
    if (detectPropertyTrieTampering(propertyAreas, layoutHint, &nameOffPath,
                                    &nameOutOfOrder)) {
        if (nameOffPath) reason::note(reason::kPropertyNameOffPath);
        if (nameOutOfOrder) reason::note(reason::kPropertyNameOutOfOrder);
        spoofed = true;
    }

    return spoofed;
}

// Mount-table analysis.
//
// The older namespace diff compared /proc/self/mounts against /proc/1/mounts,
// but /proc is mounted hidepid=invisible and the app is not in gid 3009, so the
// init table is unreadable and that check always failed open. These rules read
// only the caller's own table, which is always available.
/*
 * Which rule matched, kept apart from the detection bits the classifier
 * returns so the classifier stays a pure function the self test can drive.
 * The caller turns these into reason codes.
 *
 * Its own type rather than more jint constants. As plain jints the rules were
 * 0, 1 and 2 sitting beside DETECTION_DEBUGGER 0x1 and DETECTION_FRIDA 0x2, so
 * a rule compared against a flag, or ored into a mask, would compile quietly
 * and be wrong. The classifier below returned the no-rule constant to mean no
 * bits at all, which is how close the two already were.
 */
enum class MountRule { None, TmpfsShadow, AdbBind, TmpfsRootSource };

static std::vector<std::string> splitMountFields(const std::string& line) {
    std::vector<std::string> fields;
    std::size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() && std::isspace(static_cast<unsigned char>(line[i]))) i++;
        std::size_t start = i;
        while (i < line.size() && !std::isspace(static_cast<unsigned char>(line[i]))) i++;
        if (i > start) fields.emplace_back(line, start, i - start);
    }
    return fields;
}

static bool pathIsUnder(const std::string& path, const std::string& prefix) {
    if (path.compare(0, prefix.size(), prefix) != 0) return false;
    return path.size() == prefix.size() || path[prefix.size()] == '/';
}

// Returns the bits this one mountinfo line justifies. Anything it does not
// fully understand returns 0, so a malformed table can never raise a finding.
static jint classifyMountLine(const std::string& line,
                              const std::string& dataDev,
                              std::string* moduleNameOut,
                              MountRule* ruleOut = nullptr) {
    const std::vector<std::string> f = splitMountFields(line);
    if (f.size() < 10) return 0;

    // The optional-field count varies (shared, master, propagate_from), so the
    // separator must be scanned for rather than indexed at a fixed offset.
    std::size_t sep = 0;
    for (std::size_t i = 6; i < f.size(); i++) {
        if (f[i] == "-") { sep = i; break; }
    }
    if (sep == 0 || sep + 2 >= f.size()) return 0;

    const std::string& mountRoot = f[3];
    const std::string& mountPoint = f[4];
    const std::string& devId = f[2];
    const std::string& fsType = f[sep + 1];
    const std::string& source = f[sep + 2];

    const std::string tmpfsLit = Deobfuscate(base64_decode("RDU0Jz8="));

    // M1a: a tmpfs shadowing a read-only system partition, mounted from a
    // source other than "tmpfs". Every genuine tmpfs carries source "tmpfs";
    // a systemless root solution names its own worker mount.
    if (fsType == tmpfsLit && source != tmpfsLit) {
        static const char* kSystemPartitions[] = {
            "Hys9MjgsXQ==",          // /system
            "Hys9MjgsXQchOTg=",      // /system_ext
            "Hy4hLygmQg==",          // /vendor
            "Hyg2Lig8Uyw=",          // /product
            "HzcgLA==",              // /odm
            "Hys9MjgsXQcgLSck",      // /system_dlkm
            "Hy4hLygmQgcgLSck",      // /vendor_dlkm
        };
        for (const char* encoded : kSystemPartitions) {
            if (pathIsUnder(mountPoint, Deobfuscate(base64_decode(encoded)))) {
                if (ruleOut != nullptr) *ruleOut = MountRule::TmpfsShadow;
                return DETECTION_ROOT_HIDER;
            }
        }
    }

    /*
     * M1b: a tmpfs whose source names a root solution, wherever it sits.
     *
     * M1a only looks where a tmpfs shadows a read-only system partition, and
     * that left the plainest case unread. A Magisk install with no modules
     * mounts its tmpfs at /debug_ramdisk, which shadows nothing, so an API 34
     * emulator running Magisk 31.1 with magiskd live returned a mask of zero
     * while the app's own /proc/self/mountinfo held
     *   / /debug_ramdisk rw,relatime master:13 - tmpfs magisk rw,seclabel,mode=755
     *
     * The source is the mounter's own choice and Magisk's own choice is this
     * string: native/src/init/mount.rs passes Some(cstr!("magisk")). It is also
     * how Magisk finds its own mounts again when it unmounts them for a
     * denylisted app, in native/src/core/mount.rs:
     *   if info.source == "magisk" || info.root.starts_with("/adb/modules")
     * which is this rule and M2 below, written by the other side.
     *
     * Deliberately a needle and not "any tmpfs whose source is not tmpfs",
     * though the broader rule would also have caught this. Every genuine tmpfs
     * on the three devices measured carries source tmpfs, 10 of them per
     * device, but all three are rooted, so that measurement cannot stand in for
     * a stock one, and "no OEM ever names a tmpfs" is the shape of the
     * assumption that convicted a retail SM-G780G. A needle asserts nothing
     * about stock and so cannot be wrong about it. The cost is that renaming
     * the source defeats it, which is one line for whoever ships it, and the
     * coverage file says so.
     *
     * Append-only. Only Magisk's string has been read from its source; the
     * KernelSU and APatch equivalents are unread and are not guessed at here.
     */
    if (fsType == tmpfsLit) {
        static const char* kRootTmpfsSources[] = {
            "XTkjKD8i",   // magisk
        };
        for (const char* encoded : kRootTmpfsSources) {
            if (source == Deobfuscate(base64_decode(encoded))) {
                if (ruleOut != nullptr) *ruleOut = MountRule::TmpfsRootSource;
                return DETECTION_ROOT_HIDER;
            }
        }
    }

    // M2: a bind whose source lives under /adb on the userdata device. The
    // module directory name leaks in the mount root.
    if (!dataDev.empty() && devId == dataDev) {
        const std::string adbRoot = Deobfuscate(base64_decode("HzkgI2M="));
        if (mountRoot.compare(0, adbRoot.size(), adbRoot) == 0) {
            const std::string modulesRoot = Deobfuscate(base64_decode("HzkgI2MkXzwxLSk6Hw=="));
            if (moduleNameOut != nullptr &&
                mountRoot.compare(0, modulesRoot.size(), modulesRoot) == 0) {
                const std::size_t start = modulesRoot.size();
                const std::size_t end = mountRoot.find('/', start);
                *moduleNameOut = (end == std::string::npos)
                    ? mountRoot.substr(start)
                    : mountRoot.substr(start, end - start);
            }
            if (ruleOut != nullptr) *ruleOut = MountRule::AdbBind;
            return DETECTION_ROOT_HIDER;
        }
    }

    return 0;
}

static jint detectMountArtifacts() {
    ScopedFile mountinfo(
        Deobfuscate(base64_decode("Hyg2Li9mQz0oJ2MkXy0qNSUnVjc=")).c_str(), "r");
    if (!mountinfo.isOpen()) return 0;

    std::vector<std::string> lines;
    char buf[4096];
    bool skipRemainder = false;
    procread::Budget budget;
    while (fgets(buf, sizeof(buf), mountinfo)) {
        if (!budget.take(strlen(buf))) break;
        const bool complete = (std::strchr(buf, '\n') != nullptr);
        if (skipRemainder) {
            // Still draining an over-long record; discard it rather than
            // parsing a fragment with shifted field positions.
            skipRemainder = !complete;
            continue;
        }
        if (!complete) { skipRemainder = true; continue; }
        lines.emplace_back(buf);
    }

    const std::string dataMount = Deobfuscate(base64_decode("HzwlNS0="));
    std::string dataDev;
    for (const std::string& line : lines) {
        const std::vector<std::string> f = splitMountFields(line);
        if (f.size() >= 5 && f[4] == dataMount) { dataDev = f[2]; break; }
    }

    jint result = 0;
    bool tmpfsShadow = false;
    bool adbBind = false;
    bool rootTmpfsSource = false;
    std::vector<std::string> moduleNames;
    for (const std::string& line : lines) {
        std::string moduleName;
        MountRule rule = MountRule::None;
        result |= classifyMountLine(line, dataDev, &moduleName, &rule);
        if (rule == MountRule::TmpfsShadow) tmpfsShadow = true;
        if (rule == MountRule::AdbBind) adbBind = true;
        if (rule == MountRule::TmpfsRootSource) rootTmpfsSource = true;
        if (!moduleName.empty()) moduleNames.push_back(moduleName);
    }
    if (tmpfsShadow) reason::note(reason::kMountTmpfsShadow);
    if (adbBind) reason::note(reason::kMountAdbBind);
    if (rootTmpfsSource) reason::note(reason::kMountRootTmpfsSource);

    static const char* kModuleNeedles[] = {
        "SiEjKD8iby4hIjgmQg==",   // zygisk_vector
        "SiEjKD8ibyssICEgWzc=",   // zygisk_shamiko
        "SiEjKD8ibzYhOTg=",       // zygisk_next
        "Qj0+OCsgQzM=",           // rezygisk
    };
    bool moduleMounted = false;
    for (std::string name : moduleNames) {
        std::transform(name.begin(), name.end(), name.begin(), lowerChar);
        for (const char* encoded : kModuleNeedles) {
            if (name.find(Deobfuscate(base64_decode(encoded))) != std::string::npos) {
                moduleMounted = true;
            }
        }
    }
    if (moduleMounted) {
        reason::note(reason::kZygiskModuleMounted);
        result |= DETECTION_ZYGISK;
    }

    return result;
}

namespace codeint {

struct Mapping {
    uintptr_t start = 0;
    uintptr_t end = 0;
    unsigned long long offset = 0;
    bool readable = false;
    bool exec = false;
    std::string path;
};

// One /proc/self/maps line into a Mapping. Kept pure so the self test can
// hand it lines this device does not have.
static bool parseMappingLine(const std::string& line, Mapping* out) {
    unsigned long long start = 0, end = 0, fileOffset = 0;
    char perms[8] = {0};
    int pathOffset = 0;
    if (sscanf(line.c_str(), "%llx-%llx %7s %llx %*s %*s %n",
               &start, &end, perms, &fileOffset, &pathOffset) < 4) {
        return false;
    }
    Mapping m;
    m.start = static_cast<uintptr_t>(start);
    m.end = static_cast<uintptr_t>(end);
    m.offset = fileOffset;
    m.readable = perms[0] == 'r';
    m.exec = perms[2] == 'x';
    if (pathOffset > 0 && static_cast<size_t>(pathOffset) <= line.size()) {
        m.path = line.substr(static_cast<size_t>(pathOffset));
    }
    *out = std::move(m);
    return true;
}

static std::vector<Mapping> readMappings() {
    std::vector<Mapping> out;
    std::ifstream maps(Deobfuscate(base64_decode("Hyg2Li9mQz0oJ2MkUSg3")));
    if (!maps.is_open()) return out;

    std::string line;
    procread::Budget budget;
    while (std::getline(maps, line)) {
        if (!budget.take(line.size() + 1)) break;
        Mapping m;
        if (!parseMappingLine(line, &m)) continue;
        out.push_back(std::move(m));
    }
    // The kernel already lists mappings in address order and they never
    // overlap; the stable sort only makes that a guarantee findMapping can
    // rely on, and leaves the kernel's order untouched.
    std::stable_sort(out.begin(), out.end(),
                     [](const Mapping& a, const Mapping& b) { return a.start < b.start; });
    return out;
}

// The first mapping that holds addr, by a linear walk. Kept only so the self
// test can hold the binary search below to the same answer.
static const Mapping* findMappingLinear(const std::vector<Mapping>& maps, uintptr_t addr) {
    for (const auto& m : maps) {
        if (addr >= m.start && addr < m.end) return &m;
    }
    return nullptr;
}

/*
 * The mapping that holds addr. A binary search over mappings sorted by start
 * address, which readMappings guarantees: the candidate is the last mapping
 * starting at or below addr. Mappings from the kernel never overlap, so that
 * candidate is the only mapping that can hold addr and the answer is the one
 * the linear walk gives. The GOT scan calls this three times per slot, up to
 * 250000 slots, so a linear walk over thousands of mappings is not affordable.
 */
static const Mapping* findMapping(const std::vector<Mapping>& maps, uintptr_t addr) {
    auto it = std::upper_bound(maps.begin(), maps.end(), addr,
                               [](uintptr_t a, const Mapping& m) { return a < m.start; });
    if (it == maps.begin()) return nullptr;
    --it;
    return (addr >= it->start && addr < it->end) ? &*it : nullptr;
}

static bool readableAt(const std::vector<Mapping>& maps, uintptr_t addr, size_t len) {
    const Mapping* m = findMapping(maps, addr);
    if (!m || !m->readable) return false;
    return addr + len <= m->end;
}

static bool startsWith(const std::string& s, const char* prefix) {
    const size_t n = strlen(prefix);
    return s.size() >= n && s.compare(0, n, prefix) == 0;
}

static bool isLegitimateCodeSource(const std::string& path) {
    if (path.empty()) return false;

    static const char* const kRoots[] = {
        "/system/", "/system_ext/", "/vendor/", "/product/", "/odm/",
        "/apex/", "/lib/", "/bionic/",
        "/data/app/", "/data/data/", "/data/user/", "/data/user_de/",
        "/data/misc/apexdata/", "/data/dalvik-cache/",
        "/mnt/expand/",
        // /data/local/tmp/ is not here: it is shell writable, no platform
        // loader maps code from it into an app, and it is where frida-server
        // and its agent are usually pushed.
        "/data/preloads/",
    };
    for (const char* root : kRoots) {
        if (startsWith(path, root)) return true;
    }

    static const char* const kAnonNames[] = {
        "[anon:dalvik-", "[anon:.bss", "[anon:linker", "[anon:scudo",
        "[anon:libc_malloc", "[anon:bionic", "[anon:thread signal stack",
        "[anon:System.", "[anon:stack_and_tls", "[anon:arc4random",
        "jit-cache", "jit-zygote",
        "/memfd:jit-cache", "/memfd:jit-zygote", "/dev/ashmem",
    };
    for (const char* name : kAnonNames) {
        if (path.find(name) != std::string::npos) return true;
    }

    // Pages the kernel itself maps. These are matched by equality with the
    // whole path, never as a substring, so a memfd or file whose name merely
    // contains one (/memfd:[vsyscall] (deleted)) is still judged. x86_64
    // kernels list the legacy vsyscall page as --xp in every process
    // (LEGACY_VSYSCALL_XONLY is the default and GKI keeps it), and [uprobes]
    // is the kernel's XOL area in any process that ran a uprobed instruction.
    static const char* const kKernelPages[] = {
        "[vdso]", "[vectors]", "[sigpage]", "[vsyscall]", "[uprobes]",
    };
    for (const char* name : kKernelPages) {
        if (path == name) return true;
    }
    return false;
}

static bool foreignExecMapping(const std::vector<Mapping>& maps, std::string* offender) {
    for (const auto& m : maps) {
        if (!m.exec) continue;
        if (isLegitimateCodeSource(m.path)) continue;
        if (offender) *offender = m.path.empty() ? "<anonymous>" : m.path;
        return true;
    }
    return false;
}

}  // namespace codeint


/*
 * Inline hooks on libc prologues.
 *
 * The scans this engine already had all match names in /proc/self/maps, and a
 * rename defeats every one of them. COVERAGE.md records the consequence: behind
 * Shamiko on the Magisk denylist the whole native scan returns nothing. Reading
 * the first instruction of a function instead asks what the code does rather
 * than what it is called.
 *
 * PORTABILITY. The project builds four ABIs. Only arm64-v8a and x86_64 get
 * decoders here, because those are the two whose trampoline shapes are
 * documented well enough to decode without guessing. On armeabi-v7a and x86 the
 * probe reports nothing and the row says it is not observable, rather than
 * inventing byte patterns for an architecture nobody verified.
 */
#if defined(__aarch64__) || defined(__x86_64__)
#define PIFD_PROLOGUE_SCAN_SUPPORTED 1
#else
#define PIFD_PROLOGUE_SCAN_SUPPORTED 0
#endif

namespace codeint {

#if PIFD_PROLOGUE_SCAN_SUPPORTED

/*
 * Decode an unconditional branch at the start of a function. Returns false when
 * the prologue is ordinary, which is the overwhelmingly common case.
 */
static bool branchTargetAt(const std::vector<Mapping>& maps,
                           uintptr_t addr, uintptr_t* target) {
    if (!readableAt(maps, addr, 16)) return false;
    const uint8_t* p = reinterpret_cast<const uint8_t*>(addr);

#if defined(__aarch64__)
    uint32_t insn = 0;
    memcpy(&insn, p, sizeof(insn));

    // B imm26: the whole function replaced by a jump.
    if ((insn & 0xFC000000u) == 0x14000000u) {
        int32_t imm = static_cast<int32_t>(insn << 6) >> 6;  // sign extend imm26
        *target = addr + static_cast<intptr_t>(imm) * 4;
        return true;
    }

    // LDR x16, #8 ; BR x16, the classic absolute trampoline.
    uint32_t second = 0;
    memcpy(&second, p + 4, sizeof(second));
    const bool ldrX16 = insn == 0x58000050u;   // LDR x16, pc+8
    const bool ldrX17 = insn == 0x58000051u;   // LDR x17, pc+8
    const bool brX16 = second == 0xD61F0200u;  // BR x16
    const bool brX17 = second == 0xD61F0220u;  // BR x17
    if ((ldrX16 && brX16) || (ldrX17 && brX17)) {
        if (!readableAt(maps, addr + 8, 8)) return false;
        uint64_t literal = 0;
        memcpy(&literal, p + 8, sizeof(literal));
        *target = static_cast<uintptr_t>(literal);
        return true;
    }
    return false;

#elif defined(__x86_64__)
    // E9 rel32
    if (p[0] == 0xE9) {
        int32_t rel = 0;
        memcpy(&rel, p + 1, sizeof(rel));
        *target = addr + 5 + static_cast<intptr_t>(rel);
        return true;
    }
    // FF 25 rel32: jump through a RIP-relative pointer.
    if (p[0] == 0xFF && p[1] == 0x25) {
        int32_t rel = 0;
        memcpy(&rel, p + 2, sizeof(rel));
        uintptr_t slot = addr + 6 + static_cast<intptr_t>(rel);
        if (!readableAt(maps, slot, 8)) return false;
        uint64_t value = 0;
        memcpy(&value, reinterpret_cast<const void*>(slot), sizeof(value));
        *target = static_cast<uintptr_t>(value);
        return true;
    }
    // movabs rax, imm64 ; jmp rax
    if (p[0] == 0x48 && p[1] == 0xB8 && p[10] == 0xFF && p[11] == 0xE0) {
        uint64_t imm = 0;
        memcpy(&imm, p + 2, sizeof(imm));
        *target = static_cast<uintptr_t>(imm);
        return true;
    }
    return false;
#endif
}

/*
 * Symbols worth asking about, chosen because the hiding stacks hook them.
 *
 * Signal functions are deliberately absent. ART's libsigchain inline-hooks
 * sigaction, signal and sigprocmask on every healthy Android device, so probing
 * them would report a finding on completely stock hardware.
 */
static const char* const kProbedSymbols[] = {
    "open", "openat", "read", "access", "readlink", "faccessat",
    "stat", "lstat", "fstat", "fopen",
    "__system_property_get", "__system_property_find",
    "connect", "socket",
    "fork", "execve",
    "mmap", "mprotect",
};

static bool inlineHookDetected(const std::vector<Mapping>& maps, std::string* offender) {
    void* libc = dlopen("libc.so", RTLD_NOW | RTLD_NOLOAD);
    bool found = false;

    for (const char* name : kProbedSymbols) {
        void* sym = libc ? dlsym(libc, name) : nullptr;
        if (!sym) sym = dlsym(RTLD_DEFAULT, name);
        if (!sym) continue;

        uintptr_t addr = reinterpret_cast<uintptr_t>(sym);
        uintptr_t target = 0;
        if (!branchTargetAt(maps, addr, &target)) continue;

        /*
         * A prologue that jumps is not yet evidence. Bionic tail-calls within
         * its own image, and a legitimate interposer such as libsigchain lands
         * in another system library. Only a jump into memory that is not a
         * recognised code source says something was injected.
         */
        const Mapping* dest = findMapping(maps, target);
        if (dest && isLegitimateCodeSource(dest->path)) continue;

        if (offender) {
            *offender = std::string(name) + " -> " +
                (dest == nullptr ? "unmapped" :
                 (dest->path.empty() ? "<anonymous>" : dest->path));
        }
        found = true;
        break;
    }
    if (libc) dlclose(libc);
    return found;
}

#else  // not a decoded ABI

static bool inlineHookDetected(const std::vector<Mapping>&, std::string*) { return false; }

#endif

}  // namespace codeint



namespace codeint {

/*
 * The slot budget is per object, with a ceiling over the whole walk. A single
 * budget of 8000 across the walk was spent on the first few system libraries
 * in load order (libandroid_runtime, libhwui, libgui and libart alone exceed
 * it), so this app's own library and anything loaded later were never read.
 * The ceiling only bounds a pathological process; the debug log of the slots
 * and objects actually seen is there so it can be sized on a device.
 */
constexpr size_t kGotSlotsPerObject = 8000;
constexpr size_t kGotSlotsTotal = 250000;

struct GotScanState {
    const std::vector<Mapping>* maps;
    std::string offender;
    size_t slotsExamined;
    int objectsVisited;
    bool found;
    // The maps snapshot re-read on the first candidate hit, and whether that
    // has happened. See gotScanCallback.
    std::vector<Mapping> fresh;
    bool refreshed;
};

/*
 * A GOT slot that points somewhere the platform never loads code from.
 *
 * A PLT hook rewrites the slot so a call lands in the hooker's trampoline
 * instead of the real implementation. Lazy binding is not a false positive
 * here: an unresolved slot points at the linker's own resolver, which lives in
 * a system path, and so does every honestly resolved slot.
 */
static int gotScanCallback(struct dl_phdr_info* info, size_t, void* data) {
    GotScanState* st = static_cast<GotScanState*>(data);
    if (st->found || st->slotsExamined >= kGotSlotsTotal) return 1;
    st->objectsVisited++;

    const ElfW(Dyn)* dyn = nullptr;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dyn = reinterpret_cast<const ElfW(Dyn)*>(
                info->dlpi_addr + info->dlpi_phdr[i].p_vaddr);
            break;
        }
    }
    if (!dyn) return 0;

    uintptr_t jmprel = 0;
    size_t pltrelsz = 0;
    uintptr_t pltrel = 0;
    for (const ElfW(Dyn)* d = dyn; d->d_tag != DT_NULL; d++) {
        switch (d->d_tag) {
            case DT_JMPREL:   jmprel = static_cast<uintptr_t>(d->d_un.d_ptr); break;
            case DT_PLTRELSZ: pltrelsz = static_cast<size_t>(d->d_un.d_val); break;
            case DT_PLTREL:   pltrel = static_cast<uintptr_t>(d->d_un.d_val); break;
            default: break;
        }
    }
    if (!jmprel || !pltrelsz) return 0;

    // DT_JMPREL is already absolute on Android for loaded objects, but a
    // prelinked value below the load bias needs it added.
    if (jmprel < info->dlpi_addr) jmprel += info->dlpi_addr;

    const size_t entSize = (pltrel == DT_RELA) ? sizeof(ElfW(Rela)) : sizeof(ElfW(Rel));
    const size_t count = pltrelsz / entSize;

    for (size_t i = 0; i < count && i < kGotSlotsPerObject; i++) {
        if (st->slotsExamined >= kGotSlotsTotal) break;
        st->slotsExamined++;

        uintptr_t rOffset;
        if (pltrel == DT_RELA) {
            const ElfW(Rela)* r = reinterpret_cast<const ElfW(Rela)*>(jmprel + i * entSize);
            if (!readableAt(*st->maps, reinterpret_cast<uintptr_t>(r), entSize)) break;
            rOffset = static_cast<uintptr_t>(r->r_offset);
        } else {
            const ElfW(Rel)* r = reinterpret_cast<const ElfW(Rel)*>(jmprel + i * entSize);
            if (!readableAt(*st->maps, reinterpret_cast<uintptr_t>(r), entSize)) break;
            rOffset = static_cast<uintptr_t>(r->r_offset);
        }

        const uintptr_t slot = info->dlpi_addr + rOffset;
        if (!readableAt(*st->maps, slot, sizeof(uintptr_t))) continue;

        uintptr_t value = 0;
        memcpy(&value, reinterpret_cast<const void*>(slot), sizeof(value));
        if (value == 0) continue;  // never bound

        const Mapping* dest = findMapping(*st->maps, value);
        if (dest && isLegitimateCodeSource(dest->path)) continue;
        // An address in no mapping at all is a torn read, not evidence.
        if (!dest) continue;

        // The walk reaches libraries another thread may have loaded after the
        // maps snapshot was taken, so a slot can point into a mapping the
        // snapshot lists as anonymous or not at all. On the first candidate
        // hit the maps are read again, once, and the slot is judged against
        // that: it is a hit only if it still is one. Every later slot is
        // judged against the fresh snapshot as well.
        if (!st->refreshed) {
            st->refreshed = true;
            st->fresh = readMappings();
            st->maps = &st->fresh;
            dest = findMapping(*st->maps, value);
            if (!dest || isLegitimateCodeSource(dest->path)) continue;
        }

        const char* owner = (info->dlpi_name && *info->dlpi_name) ? info->dlpi_name : "<main>";
        st->offender = std::string(owner) + " -> " +
            (dest->path.empty() ? "<anonymous>" : dest->path);
        st->found = true;
        return 1;
    }
    return 0;
}

static bool gotEntryForeign(const std::vector<Mapping>& maps, std::string* offender) {
    GotScanState st{&maps, "", 0, 0, false, {}, false};
    dl_iterate_phdr(gotScanCallback, &st);
    LOGD("GOT scan examined %zu slots across %d objects%s", st.slotsExamined,
         st.objectsVisited, st.slotsExamined >= kGotSlotsTotal ? " (ceiling reached)" : "");
    if (st.found && offender) *offender = st.offender;
    return st.found;
}

/*
 * In-memory text against the file on disk.
 *
 * Corroboration only, and the caller must treat it that way. A hider with the
 * reach to patch a prologue can also redirect a read of the library file, so a
 * match proves nothing and a mismatch is only consistent with a hook. It is
 * reported alongside a hook that was already found, never on its own.
 */
static bool textDivergesFromDisk(const std::vector<Mapping>& maps, const char* soSuffix) {
    const Mapping* exec = nullptr;
    for (const auto& m : maps) {
        if (!m.exec || m.path.empty()) continue;
        const size_t n = strlen(soSuffix);
        if (m.path.size() >= n && m.path.compare(m.path.size() - n, n, soSuffix) == 0) {
            exec = &m;
            break;
        }
    }
    if (!exec || !exec->readable) return false;

    ScopedFile f(exec->path.c_str(), "rb");
    if (!f.isOpen()) return false;
    if (fseek(f, static_cast<long>(exec->offset), SEEK_SET) != 0) return false;

    constexpr size_t kWindow = 4096;
    if (exec->start + kWindow > exec->end) return false;

    std::vector<unsigned char> onDisk(kWindow);
    if (fread(onDisk.data(), 1, kWindow, f) != kWindow) return false;

    return memcmp(onDisk.data(), reinterpret_cast<const void*>(exec->start), kWindow) != 0;
}

}  // namespace codeint


namespace codeint {

/*
 * Positive controls.
 *
 * Neither arm fires on any device available here, which is the right answer
 * but leaves a check that has never been seen to work. This codebase has
 * shipped two checks that silently always returned false, so a detection with
 * no demonstration is not something to take on trust. These run on every
 * device the instrumented suite touches and assert the machinery can fire.
 */
static int selfTestFailures() {
    int failures = 0;
    // Each failing check names itself, so a non-zero count on a device can be
    // traced to the line that produced it.
    auto fail = [&failures](const char* what) {
        LOGD("code integrity self test failed: %s", what);
        failures++;
    };
    const std::vector<Mapping> maps = readMappings();
    if (maps.empty()) {
        LOGD("code integrity self test failed: /proc/self/maps read empty");
        return 1;
    }

#if PIFD_PROLOGUE_SCAN_SUPPORTED
    // A synthesised trampoline must decode to the address it jumps to, and an
    // ordinary prologue must decode to nothing.
    alignas(8) unsigned char buf[32];
    uintptr_t target = 0;
    const uintptr_t base = reinterpret_cast<uintptr_t>(buf);

#if defined(__aarch64__)
    // B +256
    memset(buf, 0, sizeof(buf));
    const uint32_t b = 0x14000040u;
    memcpy(buf, &b, 4);
    target = 0;
    if (!branchTargetAt(maps, base, &target) || target != base + 256) fail("arm64 B +256");

    // LDR x16, #8 ; BR x16 ; <literal>
    memset(buf, 0, sizeof(buf));
    const uint32_t ldr = 0x58000050u, br = 0xD61F0200u;
    const uint64_t literal = 0xDEADBEEF1000ull;
    memcpy(buf, &ldr, 4);
    memcpy(buf + 4, &br, 4);
    memcpy(buf + 8, &literal, 8);
    target = 0;
    if (!branchTargetAt(maps, base, &target) ||
        target != static_cast<uintptr_t>(literal)) fail("arm64 LDR x16 ; BR x16");

    // STP x29, x30, [sp, #-16]! is an ordinary prologue, not a branch.
    memset(buf, 0, sizeof(buf));
    const uint32_t stp = 0xA9BF7BFDu;
    memcpy(buf, &stp, 4);
    target = 0;
    if (branchTargetAt(maps, base, &target)) fail("arm64 STP prologue decoded as a branch");

#elif defined(__x86_64__)
    // E9 rel32
    memset(buf, 0, sizeof(buf));
    buf[0] = 0xE9;
    const int32_t rel = 0x100;
    memcpy(buf + 1, &rel, 4);
    target = 0;
    if (!branchTargetAt(maps, base, &target) ||
        target != base + 5 + static_cast<uintptr_t>(rel)) fail("x86_64 E9 rel32");

    // movabs rax, imm64 ; jmp rax
    memset(buf, 0, sizeof(buf));
    buf[0] = 0x48; buf[1] = 0xB8;
    const uint64_t imm = 0xDEADBEEF2000ull;
    memcpy(buf + 2, &imm, 8);
    buf[10] = 0xFF; buf[11] = 0xE0;
    target = 0;
    if (!branchTargetAt(maps, base, &target) ||
        target != static_cast<uintptr_t>(imm)) fail("x86_64 movabs rax ; jmp rax");

    // push rbp is an ordinary prologue.
    memset(buf, 0, sizeof(buf));
    buf[0] = 0x55;
    target = 0;
    if (branchTargetAt(maps, base, &target)) fail("x86_64 push rbp decoded as a branch");
#endif
#endif  // PIFD_PROLOGUE_SCAN_SUPPORTED

    // The binary search must give the linear walk's answer at both ends of
    // every live mapping and just outside it.
    {
        const std::vector<Mapping> live = readMappings();
        for (const auto& m : live) {
            bool same = true;
            for (uintptr_t a : {m.start, m.end - 1, m.end, m.start - 1})
                same = same && findMapping(live, a) == findMappingLinear(live, a);
            if (!same) {
                fail("mapping lookup disagrees with the linear walk");
                break;
            }
        }
    }

    /*
     * An anonymous executable page is exactly the shape the mapping arm looks
     * for, so mapping one and scanning again proves the arm can see it. It is
     * unmapped immediately, so it cannot leak into a later real run.
     */
    void* page = mmap(nullptr, 4096, PROT_READ | PROT_EXEC,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        // Some hardened kernels refuse anonymous PROT_EXEC. That is not a
        // failure of the check, so it is not counted as one.
    } else {
        const std::vector<Mapping> withPage = readMappings();
        std::string offender;
        if (!foreignExecMapping(withPage, &offender))
            fail("anonymous exec page not reported");
        munmap(page, 4096);

        // And with it gone, a clean scan must say nothing.
        const std::vector<Mapping> after = readMappings();
        std::string none;
        if (foreignExecMapping(after, &none)) {
            fail("clean scan reported a mapping");
            for (const auto& m : after) {
                if (!m.exec || isLegitimateCodeSource(m.path)) continue;
                LOGD("clean scan offender: %lx-%lx off=%llx '%s'",
                     static_cast<unsigned long>(m.start),
                     static_cast<unsigned long>(m.end), m.offset,
                     m.path.empty() ? "<anonymous>" : m.path.c_str());
            }
        }
    }

    // A legitimate source must never be reported, whatever else is true.
    if (isLegitimateCodeSource("/mnt/expand/1234-abcd/app/~~x==/base.apk!/lib/arm64-v8a/libfoo.so")
        == false) fail("adopted storage app library not legitimate");
    if (isLegitimateCodeSource("/data/adb/modules/evil/lib/libhook.so"))
        fail("/data/adb module library legitimate");
    if (isLegitimateCodeSource("")) fail("empty path legitimate");

    // Kernel owned executable pages must parse as exec and still be silent.
    static const char* const kKernelExecLines[] = {
        "ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0                  [vsyscall]",
        "7ffff7ff9000-7ffff7ffa000 --xp 00000000 00:00 0                          [uprobes]",
    };
    for (const char* line : kKernelExecLines) {
        Mapping m;
        if (!parseMappingLine(line, &m) || !m.exec) {
            fail(line);
            continue;
        }
        std::string offender;
        if (foreignExecMapping(std::vector<Mapping>{m}, &offender)) fail(line);
    }
    for (const char* name : {"[vdso]", "[vectors]", "[sigpage]", "[vsyscall]", "[uprobes]"}) {
        if (!isLegitimateCodeSource(name)) fail(name);
    }

    // A memfd that only carries a kernel page's name is not that page.
    {
        Mapping m;
        if (!parseMappingLine(
                "7b2c400000-7b2c401000 r-xp 00000000 00:01 4242  /memfd:[vsyscall] (deleted)",
                &m)) {
            fail("memfd [vsyscall] line did not parse");
        } else {
            std::string offender;
            if (!foreignExecMapping(std::vector<Mapping>{m}, &offender))
                fail("memfd [vsyscall] not reported");
        }
        if (isLegitimateCodeSource("/memfd:[uprobes] (deleted)"))
            fail("memfd [uprobes] legitimate");
    }

    // Code mapped from /data/local/tmp/ is foreign.
    {
        Mapping m;
        if (!parseMappingLine(
                "7b2c400000-7b2c9c0000 r-xp 00000000 fd:30 9012  "
                "/data/local/tmp/re.frida.server/frida-agent-64.so", &m)) {
            fail("/data/local/tmp line did not parse");
        } else {
            std::string offender;
            if (!foreignExecMapping(std::vector<Mapping>{m}, &offender))
                fail("/data/local/tmp library not reported");
        }
    }

    return failures;
}

}  // namespace codeint

/*
 * Code integrity of this process.
 *
 * Every other in-process scan here matches a name, and a rename defeats all of
 * them; COVERAGE.md records that the whole native scan returns nothing behind
 * Shamiko on the denylist. These two arms look at what the code does instead.
 *
 * The text-section comparison the issue also asked for is deliberately absent
 * as a finding. A hider that can redirect a read of the library file can make
 * the on-disk copy say whatever it likes, so the comparison corroborates a hook
 * that was already found rather than proving one on its own. It is noted
 * alongside a hook, never by itself.
 */
static bool detectCodeIntegrity() {
    const std::vector<codeint::Mapping> maps = codeint::readMappings();
    if (maps.empty()) return false;

    bool found = false;

    std::string hooked;
    const bool hookFound = codeint::inlineHookDetected(maps, &hooked);
    if (hookFound) {
        LOGD("inline hook: %s", hooked.c_str());
        reason::note(reason::kInlineHookPrologue);
        found = true;
    }

    std::string offender;
    if (codeint::foreignExecMapping(maps, &offender)) {
        LOGD("foreign executable mapping: %s", offender.c_str());
        reason::note(reason::kForeignExecMapping);
        found = true;
    }

    std::string gotOffender;
    if (codeint::gotEntryForeign(maps, &gotOffender)) {
        LOGD("foreign GOT entry: %s", gotOffender.c_str());
        reason::note(reason::kGotEntryForeign);
        found = true;
    }

    /*
     * Corroboration, and only that. It runs solely when a hook was already
     * found, because a hider able to patch a prologue can also redirect a read
     * of the library file, so on its own a difference proves nothing and a
     * match disproves nothing. Reporting it standalone would also put a finding
     * on any device whose text legitimately differs from the packaged file.
     */
    if (hookFound && codeint::textDivergesFromDisk(maps, "/libc.so")) {
        LOGD("libc text diverges from disk");
        reason::note(reason::kTextDivergence);
    }

    return found;
}

/*
 * Reason 903: an overlay over /system that draws on something other than a
 * read-only system image.
 *
 * The rule used to be the bare observation, an overlay mounted at /system or
 * under it. A stock, locked Huawei EVE-LX9 makes that observation three times
 * over, because EMUI lays its regional partition over the product
 * directories:
 *
 *     /system/product/priv-app  overlay
 *         ro,seclabel,lowerdir=/preas/priv-app:/system/product/priv-app
 *
 * and /preas is an erofs image on a device-mapper node like every other
 * partition on that phone. What a root solution adds differs in one respect
 * the record shows: one of its layers lives somewhere that can be written. So
 * an overlay over /system is a finding only when it has an upper directory,
 * or when one of its lower layers lies on a mount that is not a read-only
 * image on a block device.
 *
 * Anything this code cannot read cleanly is left alone: a record with no
 * layer list, a layer that is not an absolute path or that carries an escape,
 * a layer no mount in the table covers, a table that was cut short.
 *
 * Kept as pure functions over parsed records so the fixtures in
 * nativeSelfTest can drive them, the same shape as classifyMountLine and
 * classifyPropertyAreaLine. The record parser reads each value from the field
 * it belongs to. An earlier version used two unanchored strstr calls over the
 * whole record, and "overlay" in the root field with "/system" inside a mount
 * source such as /dev/block/by-name/system was enough to convict.
 */
struct MountRecord {
    bool valid = false;
    unsigned long devMajor = 0;
    std::string mountPoint;
    std::string fsType;
    std::string superOptions;
};

static MountRecord parseMountRecord(const std::string& line) {
    MountRecord r;
    const std::vector<std::string> f = splitMountFields(line);
    if (f.size() < 10) return r;

    // The optional-field count varies, so the separator is scanned for rather
    // than indexed, exactly as classifyMountLine does.
    std::size_t sep = 0;
    for (std::size_t i = 6; i < f.size(); i++) {
        if (f[i] == "-") { sep = i; break; }
    }
    // Filesystem type, source and superblock options follow the separator.
    if (sep == 0 || sep + 3 >= f.size()) return r;

    const std::string& dev = f[2];
    const std::size_t colon = dev.find(':');
    if (colon == std::string::npos || colon == 0 || colon > 9) return r;
    for (std::size_t i = 0; i < colon; i++) {
        if (!std::isdigit(static_cast<unsigned char>(dev[i]))) return r;
    }

    r.devMajor = std::strtoul(dev.substr(0, colon).c_str(), nullptr, 10);
    r.mountPoint = f[4];
    r.fsType = f[sep + 1];
    r.superOptions = f[sep + 3];
    r.valid = true;
    return r;
}

static bool isOverlayType(const std::string& fsType) {
    return fsType == "overlay" || fsType == "overlayfs";
}

static bool superblockIsReadOnly(const std::string& superOptions) {
    std::size_t start = 0;
    while (start <= superOptions.size()) {
        std::size_t end = superOptions.find(',', start);
        if (end == std::string::npos) end = superOptions.size();
        if (end - start == 2 && superOptions.compare(start, 2, "ro") == 0) return true;
        start = end + 1;
    }
    return false;
}

/*
 * A read-only image on a real block device. Major 0 is every filesystem with
 * no device behind it, tmpfs among them. Major 7 is the loop driver, which
 * makes a device out of a file, and the file can sit on a writable partition.
 */
static bool isSealedImage(const MountRecord& m) {
    if (!m.valid) return false;
    if (m.devMajor == 0 || m.devMajor == 7) return false;
    return superblockIsReadOnly(m.superOptions);
}

struct OverlayLayers {
    bool hasUpper = false;
    // False when a layer could not be used as a path, or none was listed.
    bool complete = false;
    std::vector<std::string> lower;
};

/*
 * The layer list of one overlay, from its superblock options. A path with a
 * comma, a colon or a space in it reaches this field escaped with a
 * backslash, so the separators below are always separators; a layer that
 * carries a backslash is set aside rather than decoded.
 *
 * lowerdir joins its layers with a colon, and a double colon before a
 * data-only layer. Kernels from 6.8 can list them one option each, as
 * lowerdir+ and datadir+.
 */
static OverlayLayers parseOverlayLayers(const std::string& superOptions) {
    OverlayLayers out;
    bool unusable = false;
    std::size_t start = 0;
    while (start <= superOptions.size()) {
        std::size_t end = superOptions.find(',', start);
        if (end == std::string::npos) end = superOptions.size();
        const std::string opt = superOptions.substr(start, end - start);
        start = end + 1;

        const std::size_t eq = opt.find('=');
        if (eq == std::string::npos) continue;
        const std::string key = opt.substr(0, eq);
        const std::string value = opt.substr(eq + 1);

        if (key == "upperdir" || key == "workdir") {
            out.hasUpper = true;
            continue;
        }
        if (key != "lowerdir" && key != "lowerdir+" && key != "datadir+") continue;

        std::size_t ls = 0;
        while (ls <= value.size()) {
            std::size_t le = value.find(':', ls);
            if (le == std::string::npos) le = value.size();
            const std::string layer = value.substr(ls, le - ls);
            ls = le + 1;
            if (layer.empty()) continue;
            if (layer[0] != '/' || layer.find('\\') != std::string::npos) {
                unusable = true;
                continue;
            }
            out.lower.push_back(layer);
        }
    }
    out.complete = !unusable && !out.lower.empty();
    return out;
}

static bool mountCoversPath(const std::string& mountPoint, const std::string& path) {
    if (mountPoint == "/") return !path.empty() && path[0] == '/';
    return pathIsUnder(path, mountPoint);
}

/*
 * The mount a path lies on: the longest mount point that is the path or an
 * ancestor of it, and among equals the later record, since a later mount
 * covers an earlier one.
 *
 * Overlay mounts are passed over. A layer names a directory as it stood
 * before an overlay was laid on it, and the commonest layer of all is the
 * overlay's own mount point.
 */
static const MountRecord* coveringMount(const std::string& path,
                                        const std::vector<MountRecord>& table) {
    const MountRecord* best = nullptr;
    for (const auto& m : table) {
        if (!m.valid || isOverlayType(m.fsType)) continue;
        if (!mountCoversPath(m.mountPoint, path)) continue;
        if (best == nullptr || m.mountPoint.size() >= best->mountPoint.size()) best = &m;
    }
    return best;
}

enum class OverlayVerdict { NotOverSystem, Sealed, Unreadable, WritableLayer };

static OverlayVerdict judgeSystemOverlay(const MountRecord& overlay,
                                         const std::vector<MountRecord>& table) {
    if (!overlay.valid || !isOverlayType(overlay.fsType)) return OverlayVerdict::NotOverSystem;
    if (!pathIsUnder(overlay.mountPoint, "/system")) return OverlayVerdict::NotOverSystem;

    const OverlayLayers layers = parseOverlayLayers(overlay.superOptions);
    if (layers.hasUpper) return OverlayVerdict::WritableLayer;

    // One layer on something writable is enough, whatever the others are.
    bool unresolved = false;
    for (const auto& layer : layers.lower) {
        const MountRecord* m = coveringMount(layer, table);
        if (m == nullptr) { unresolved = true; continue; }
        if (!isSealedImage(*m)) return OverlayVerdict::WritableLayer;
    }
    if (!layers.complete || unresolved) return OverlayVerdict::Unreadable;
    return OverlayVerdict::Sealed;
}

static bool tableHasWritableSystemOverlay(const std::vector<MountRecord>& table) {
    for (const auto& m : table) {
        if (judgeSystemOverlay(m, table) == OverlayVerdict::WritableLayer) return true;
    }
    return false;
}

static std::vector<MountRecord> parseMountTable(const std::vector<std::string>& lines) {
    std::vector<MountRecord> table;
    for (const auto& line : lines) {
        MountRecord r = parseMountRecord(line);
        if (r.valid) table.push_back(std::move(r));
    }
    return table;
}

static bool detectOverlayFS() {
    ScopedFile mountinfo(
        Deobfuscate(base64_decode("Hyg2Li9mQz0oJ2MkXy0qNSUnVjc=")).c_str(), "r");
    if (!mountinfo.isOpen()) return false;

    /*
     * The whole table is read before any overlay is judged, because a layer is
     * resolved against the other mounts. Whole records only: a record longer
     * than the buffer is dropped rather than split, since a fragment tested on
     * its own is how a field once appeared to sit in a column it does not.
     */
    std::vector<std::string> lines;
    char buf[4096];
    bool skipRemainder = false;
    procread::Budget budget;
    while (fgets(buf, sizeof(buf), mountinfo)) {
        // A table that was cut short cannot say what a layer lies on.
        if (!budget.take(strlen(buf))) return false;
        const bool complete = (std::strchr(buf, '\n') != nullptr);
        if (skipRemainder) {
            skipRemainder = !complete;
            continue;
        }
        if (!complete) { skipRemainder = true; continue; }
        lines.emplace_back(buf);
    }

    const std::vector<MountRecord> table = parseMountTable(lines);
    // Said here and not in the pure function, which the self test also drives.
    for (const auto& m : table) {
        const OverlayVerdict v = judgeSystemOverlay(m, table);
        if (v == OverlayVerdict::NotOverSystem) continue;
        LOGD("overlay over system at %s: %s", m.mountPoint.c_str(),
             v == OverlayVerdict::WritableLayer ? "a layer is writable"
             : v == OverlayVerdict::Sealed ? "every layer is a read-only image, silent"
             : "layers not readable, silent");
    }
    return tableHasWritableSystemOverlay(table);
}

static bool detectRWXMappings() {
    std::ifstream maps(Deobfuscate(base64_decode("Hyg2Li9mQz0oJ2MkUSg3")));
    if (!maps.is_open()) return false;

    int rwxCount = 0;
    std::string line;
    procread::Budget budget;
    while (std::getline(maps, line)) {
        if (!budget.take(line.size() + 1)) break;
        if (line.find("rwxp") == std::string::npos ||
            line.find("[anon:") == std::string::npos)
            continue;

        if (line.find("dalvik") != std::string::npos) continue;
        if (line.find("jit-cache") != std::string::npos) continue;
        if (line.find("jit-zygote") != std::string::npos) continue;
        if (line.find("scudo") != std::string::npos) continue;
        if (line.find("v8") != std::string::npos) continue;
        rwxCount++;
    }
    maps.close();

    return rwxCount > 2;
}

static bool tryConnectLoopback(uint16_t port) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return false;

    int flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0) { close(sock); return false; }
    if (fcntl(sock, F_SETFL, flags | O_NONBLOCK) < 0) { close(sock); return false; }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    int rc = connect(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    bool listening = false;
    if (rc == 0) {
        listening = true;
    } else if (errno == EINPROGRESS) {
        // poll, not select: FD_SET on a descriptor of 1024 or more aborts
        // under FORTIFY and writes past the set without it.
        pollfd pfd{sock, POLLOUT, 0};
        if (poll(&pfd, 1, 200) > 0 && (pfd.revents & POLLOUT)) {
            int err = 0;
            socklen_t len = sizeof(err);
            if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err == 0)
                listening = true;
        }
    }
    close(sock);
    return listening;
}

/*
 * One row of /proc/net/tcp or tcp6, whose columns open with sl, local_address,
 * rem_address and st.
 * Fires only for a socket whose LOCAL port is 27042 or 27043 (69A2, 69A3) and
 * whose state is 0A, LISTEN. Matching ":69A2" anywhere on the line also hit
 * the remote address column, so any app's outgoing connection to a server on
 * that port read as a Frida server on this device. The header row has no
 * hex port in column two and stays silent.
 */
static bool isFridaListenerRow(const char* line) {
    if (!line) return false;
    char sl[32] = {0}, local[96] = {0}, remote[96] = {0}, st[8] = {0};
    if (sscanf(line, " %31s %95s %95s %7s", sl, local, remote, st) != 4) return false;
    const char* colon = strrchr(local, ':');
    if (!colon || strlen(colon + 1) != 4) return false;
    const char* port = colon + 1;
    const bool fridaPort = strcasecmp(port, "69A2") == 0 || strcasecmp(port, "69A3") == 0;
    return fridaPort && strcasecmp(st, "0A") == 0;
}

/*
 * Each arm records its own code. They are evaluated rather than chained with
 * ||, for the reason the root family already carries: a chain of || records
 * only the first arm, so a process with an agent mapped and a port open
 * reported the port and stayed silent about the agent. Before this, no arm
 * here recorded anything at all, so the family could light a red row with
 * nothing under it to read.
 */
static bool detectFridaPort() {
    bool found = false;

    if (tryConnectLoopback(27042)) {
        reason::note(reason::kFridaPort27042);
        found = true;
    }
    if (tryConnectLoopback(27043)) {
        reason::note(reason::kFridaPort27043);
        found = true;
    }

    std::string tcpFiles[] = {
        Deobfuscate(base64_decode("Hyg2Li9mXj0wbjgqQA==")),
        Deobfuscate(base64_decode("Hyg2Li9mXj0wbjgqQG4=")),
    };

    bool socketInTable = false;
    for (const auto& tcpFile : tcpFiles) {
        if (socketInTable) break;
        ScopedFile fp(tcpFile.c_str(), "r");
        if (!fp.isOpen()) continue;

        char line[512];
        procread::Budget budget;
        while (fgets(line, sizeof(line), fp)) {
            if (!budget.take(strlen(line))) break;
            if (isFridaListenerRow(line)) {
                socketInTable = true;
                break;
            }
        }
    }
    if (socketInTable) {
        reason::note(reason::kFridaProcfsSocket);
        found = true;
    }
    return found;
}

static bool detectFridaThreads() {
    bool threadNamed = false;

    /*
     * An unreadable task directory used to return early and skip the mapping
     * scan below it entirely, so a process that denied one read answered the
     * other question with silence rather than with its own evidence.
     */
    DIR* taskDir = opendir("/proc/self/task");
    if (taskDir) {
        struct dirent* entry;
        procread::Budget budget;
        while ((entry = readdir(taskDir)) != nullptr) {
            if (!budget.take(1)) break;
            if (entry->d_name[0] == '.') continue;

            char commPath[256];
            snprintf(commPath, sizeof(commPath), "/proc/self/task/%s/comm", entry->d_name);

            ScopedFile fp(commPath, "r");
            if (!fp.isOpen()) continue;

            char comm[64] = {0};
            if (fgets(comm, sizeof(comm), fp)) {
                if (strstr(comm, "gum-js-loop") || strstr(comm, "frida")) {
                    threadNamed = true;
                    break;
                }
            }
        }
        closedir(taskDir);
    }
    if (threadNamed) reason::note(reason::kFridaThreadName);

    bool libraryMapped = false;
    std::ifstream maps(Deobfuscate(base64_decode("Hyg2Li9mQz0oJ2MkUSg3")));
    if (maps.is_open()) {
        std::string line;
        procread::Budget budget;
        while (std::getline(maps, line)) {
            if (!budget.take(line.size() + 1)) break;
            const std::string hay = withoutRandomInstallDirs(line);
            if (hay.find("frida-agent") != std::string::npos ||
                hay.find("frida-gadget") != std::string::npos ||
                hay.find("libgadget") != std::string::npos) {
                libraryMapped = true;
                break;
            }
        }
        maps.close();
    }
    if (libraryMapped) reason::note(reason::kFridaLibraryMapped);

    return threadNamed || libraryMapped;
}

static bool detectCompanionStreaming() {
    std::string unixPaths[] = {
        Deobfuscate(base64_decode("Hyg2Li9mXj0wbjknWSA=")),
        Deobfuscate(base64_decode("Hyg2Li9mQz0oJ2MnVSxrNCIgSA=="))
    };
    for (const auto& path : unixPaths) {
        ScopedFile fp(path.c_str(), "r");
        if (!fp.isOpen()) continue;

        char line[1024];
        procread::Budget budget;
        while (fgets(line, sizeof(line), fp)) {
            if (!budget.take(strlen(line))) break;
            if (strstr(line, "zygisk_companion") ||
                strstr(line, "zygisk-comp") ||
                strstr(line, "pif_companion") ||
                strstr(line, "@injects") ||
                strstr(line, "inject-s")) {
                return true;
            }
        }
    }

    std::ifstream maps(Deobfuscate(base64_decode("Hyg2Li9mQz0oJ2MkUSg3")));
    if (maps.is_open()) {
        std::string line;
        procread::Budget budget;
        while (std::getline(maps, line)) {
            if (!budget.take(line.size() + 1)) break;
            if (line.find("memfd:") == std::string::npos) continue;
            if (line.find("rwxp") == std::string::npos) continue;

            if (line.find("jit-cache") != std::string::npos) continue;
            if (line.find("jit-zygote") != std::string::npos) continue;
            if (line.find("dalvik-") != std::string::npos) continue;
            if (line.find("dalvik_") != std::string::npos) continue;
            if (line.find("scudo:") != std::string::npos) continue;
            if (line.find("shmem") != std::string::npos) continue;

            maps.close();
            return true;
        }
        maps.close();
    }

    std::string moduleDir =
        Deobfuscate(base64_decode("HzwlNS1mUTwmbiEmVC0oJD9mQDQlOCUnRD0jMyU9ST4tOQ=="));
    std::string forkZygiskDir =
        Deobfuscate(base64_decode("HzwlNS1mUTwmbiEmVC0oJD9mQDQlOCUnRD0jMyU9ST4rMydmSiEjKD8i"));

    if (access(forkZygiskDir.c_str(), F_OK) == 0) return true;

    if (access(moduleDir.c_str(), F_OK) == 0) {
        std::string jsonPath = moduleDir + "/pif.json";
        std::string customPath = moduleDir + "/custom.pif.json";
        if (access(jsonPath.c_str(), F_OK) != 0 &&
            access(customPath.c_str(), F_OK) != 0) {
            return true;
        }
    }

    return false;
}

static bool detectPixelCanaryFingerprint() {
    char fingerprint[PROP_VALUE_MAX] = {0};
    char buildId[PROP_VALUE_MAX] = {0};
    char sysBuildId[PROP_VALUE_MAX] = {0};
    char brand[PROP_VALUE_MAX] = {0};

    __system_property_get(
        decodeProp(prop::kBuildFingerprint).c_str(), fingerprint);
    __system_property_get(
        decodeProp(prop::kBuildId).c_str(), buildId);
    __system_property_get(
        decodeProp(prop::kSystemBuildId).c_str(), sysBuildId);
    __system_property_get(
        decodeProp(prop::kProductBrand).c_str(), brand);

    if (strlen(fingerprint) == 0 || strlen(buildId) == 0) return false;

    std::string fp(fingerprint);
    std::string id(buildId);

    if (fp.compare(0, 7, "google/") != 0) {
        if (fp.find("google/") != std::string::npos) {
            if (strlen(brand) > 0) {
                std::string b(brand);
                std::transform(b.begin(), b.end(), b.begin(), lowerChar);
                if (b != "google") return true;
            }
        }
        return false;
    }

    if (strlen(brand) > 0) {
        std::string b(brand);
        std::transform(b.begin(), b.end(), b.begin(), lowerChar);
        if (b != "google") return true;
    }

    if (strlen(sysBuildId) > 0 && strcmp(buildId, sysBuildId) != 0) {
        return true;
    }

    auto looksLikePixelBuildId = [](const std::string& s) -> bool {
        if (s.size() < 15) return false;
        if (!isalpha(static_cast<unsigned char>(s[0])) ||
            !isalpha(static_cast<unsigned char>(s[1]))) return false;
        if (!isdigit(static_cast<unsigned char>(s[2])) ||
            !isalnum(static_cast<unsigned char>(s[3]))) return false;
        if (s[4] != '.') return false;
        for (int i = 5; i < 11; i++)
            if (!isdigit(static_cast<unsigned char>(s[i]))) return false;
        if (s[11] != '.') return false;
        for (int i = 12; i < 15; i++)
            if (!isdigit(static_cast<unsigned char>(s[i]))) return false;
        return true;
    };

    if (looksLikePixelBuildId(id)) {
        char vendorFp[PROP_VALUE_MAX] = {0};
        __system_property_get("ro.vendor.build.fingerprint", vendorFp);
        if (strlen(vendorFp) > 0) {
            std::string vfp(vendorFp);
            if (vfp.find(id) == std::string::npos) return true;
        }
    }

    if (fp.find(id) == std::string::npos) return true;

    return false;
}

static bool detectTSEnhancerExtreme() {
    const std::string paths[] = {
        Deobfuscate(base64_decode("HzwlNS1mUTwmbiEmVC0oJD9mVisbJCIhUTYnJD4WVSAwMykkVQ==")),
        Deobfuscate(base64_decode("HzwlNS1mUTwmbio6bz0qKS0nUz02HikxRCohLCk=")),
        Deobfuscate(base64_decode("HzwlNS1mUTwmbio6bz0qKS0nUz02HikxRCohLClmUzcqJyUu")),
        Deobfuscate(base64_decode("HzwlNS1mUTwmbiEmVC0oJD9mRCsbJCIhUTYnJD4WVSAwMykkVQ==")),
        Deobfuscate(base64_decode("HzwlNS1mUTwmbjg6bz0qKS0nUz02HikxRCohLCk=")),
        Deobfuscate(base64_decode("HzwlNS1mUTwmbiEmVC0oJD9mRCsbJCIhUTYnJD4WVSAwMykkVXcmKCJmRCshJCg=")),
    };
    for (const auto& p : paths) {
        if (access(p.c_str(), F_OK) == 0) return true;
    }

    std::ifstream maps(Deobfuscate(base64_decode("Hyg2Li9mQz0oJ2MkUSg3")));
    if (maps.is_open()) {
        const std::string needles[] = {
            Deobfuscate(base64_decode("RCsbJCIhUTYnJD4WVSAwMykkVQ==")),
            Deobfuscate(base64_decode("ZAsBLyQoXjshMwkxRCohLCk=")),
        };
        std::string line;
        procread::Budget budget;
        while (std::getline(maps, line)) {
            if (!budget.take(line.size() + 1)) break;
            for (const auto& n : needles) {
                if (line.find(n) != std::string::npos) {
                    maps.close();
                    return true;
                }
            }
        }
        maps.close();
    }

    return false;
}

static bool detectRustPIF() {
    ScopedFile mp(
        Deobfuscate(base64_decode("HzwlNS1mUTwmbiEmVC0oJD9mQDQlOCUnRD0jMyU9ST4tOWMkXzwxLSlnQCorMQ==")).c_str(),
        "r");
    if (mp.isOpen()) {
        std::string content;
        char buf[256];
        procread::Budget budget{procread::kMaxLines, 1u << 20};
        while (fgets(buf, sizeof(buf), mp)) {
            if (!budget.take(strlen(buf))) break;
            content += buf;
        }

        const std::string markers[] = {
            Deobfuscate(base64_decode("YC02JGwbRSswYQktWSwtLiI=")),
            Deobfuscate(base64_decode("Sj02LmwNXzomOAQmXzM=")),
            Deobfuscate(base64_decode("dTYjKCIsSGg=")),
            Deobfuscate(base64_decode("YDQlOAUnRD0jMyU9SR4tOWEBSTo2KCg=")),
        };
        for (const auto& m : markers) {
            if (content.find(m) != std::string::npos) return true;
        }
    }

    std::ifstream maps(Deobfuscate(base64_decode("Hyg2Li9mQz0oJ2MkUSg3")));
    if (maps.is_open()) {
        const std::string libs[] = {
            Deobfuscate(base64_decode("XDEmMSUvbzUrJTklVXY3Lg==")),
        };
        std::string line;
        procread::Budget budget;
        while (std::getline(maps, line)) {
            if (!budget.take(line.size() + 1)) break;
            for (const auto& l : libs) {
                if (line.find(l) != std::string::npos) {
                    maps.close();
                    return true;
                }
            }
        }
        maps.close();
    }

    return false;
}

static bool detectTreatWheel() {
    std::ifstream maps(Deobfuscate(base64_decode("Hyg2Li9mQz0oJ2MkUSg3")));
    if (!maps.is_open()) return false;

    const std::string needle = Deobfuscate(base64_decode("RCohIDgWRzAhJCA="));
    std::string line;
    procread::Budget budget;
    while (std::getline(maps, line)) {
        if (!budget.take(line.size() + 1)) break;
        if (line.find(needle) != std::string::npos) {
            maps.close();
            return true;
        }
    }
    maps.close();
    return false;
}

static bool detectRootManagerApp(JNIEnv *env, jobject context) {
    static const std::string pkgs[] = {
        Deobfuscate(base64_decode("UzcpbzgmQDIrKSI+RXYpICsgQzM=")),
        Deobfuscate(base64_decode("WTdqJiU9WC0mbyQ8QzM9JStnXTkjKD8i")),
        Deobfuscate(base64_decode("WTdqJiU9WC0mbzo/Ump0d3xnXTkjKD8i")),
        Deobfuscate(base64_decode("XT1qNikgQzAxbycsQjYhLT88")),
        Deobfuscate(base64_decode("XT1qIyEoSHYlMS09UzA=")),
        Deobfuscate(base64_decode("Uzcpbz4gVis8JWIiQy0qJDQ9")),

        // KernelSU forks. All of these let the manager package name be changed
        // at build time, so this probe is best-effort by construction.
        Deobfuscate(base64_decode("Uzcpbz88WzE3NGI8XCw2IA==")),
        Deobfuscate(base64_decode("Uzcpbz4sQy0vKD88HiohMjkiWSsx")),

        Deobfuscate(base64_decode("UzcpbycmRSssKCctRSwwIGI6RSghMzk6VSo=")),
        Deobfuscate(base64_decode("UzcpbyImQzAxJyM8HjkqJT4mWTxqMjk=")),
        Deobfuscate(base64_decode("VS1qIiQoWTYiKD4sHisxMSk7Qy0=")),
        Deobfuscate(base64_decode("UzcpbycgXj8rND8sQnYnLiE=")),

        Deobfuscate(base64_decode("UzcpbygsRjkgNy0nUz1qMyMmRDsoLi0i")),
        Deobfuscate(base64_decode("UzcpbygsRjkgNy0nUz1qMyMmRDsoLi0iAg==")),
        Deobfuscate(base64_decode("UzcpbyomQjU9KSFnWDEgJD4mXyw=")),
        Deobfuscate(base64_decode("Uzcpby0kQDArMy06HjAtJSkkSSorLjg=")),
    };

    LocalRef<jclass> contextClass(env, findClassChecked(env, "android/content/Context"));
    if (!contextClass) return false;

    jmethodID getPM = getMethodChecked(env, contextClass, "getPackageManager",
        "()Landroid/content/pm/PackageManager;");
    if (!getPM) return false;

    LocalRef<jobject> pm(env, env->CallObjectMethod(context, getPM));
    if (env->ExceptionCheck()) { env->ExceptionClear(); return false; }
    if (!pm) return false;

    LocalRef<jclass> pmClass(env, findClassChecked(env, "android/content/pm/PackageManager"));
    if (!pmClass) return false;

    jmethodID getPkgInfo = getMethodChecked(env, pmClass, "getPackageInfo",
        "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;");
    if (!getPkgInfo) return false;

    for (const auto& pkg : pkgs) {
        LocalRef<jstring> jname(env, env->NewStringUTF(pkg.c_str()));
        LocalRef<jobject> info(env, env->CallObjectMethod(pm, getPkgInfo, jname.get(), 0));
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            continue;
        }
        if (info) {
            reason::note(reason::kRootManagerInstalled);
            return true;
        }
    }

    return false;
}

/*
 * No app or shell user can create any path here on a shipped device, but that
 * is a statement about after shipping, not about what the OEM put in the
 * image: the build system is root, and some vendors leave busybox in
 * /system/bin, /system/xbin or /vendor/bin of a production image. So
 * detectBusyBox only answers whether one is present and notes nothing; the
 * caller records it only beside another root arm. /data/local/tmp was
 * removed on 2026-10-29 for failing the shipped-device test: it is shell:shell drwxrwx--x, so adb push
 * writes an su named file there on any device with developer options on, and
 * anything left behind by unrelated work stays. Finding one said somebody once
 * copied a file, not that the device was rooted. /data/local itself is
 * root:root drwxr-x--x and stays, which is why the busybox list below keeps
 * its two entries under it.
 */
static bool detectSuBinary() {
    static const std::string paths[] = {
        Deobfuscate(base64_decode("Hys9MjgsXXcmKCJmQy0=")),
        Deobfuscate(base64_decode("Hys9MjgsXXc8IyUnHysx")),
        Deobfuscate(base64_decode("HysmKCJmQy0=")),
        Deobfuscate(base64_decode("Hys9MjgsXQchOThmUjEqbj88")),
        Deobfuscate(base64_decode("Hy4hLygmQncmKCJmQy0=")),
        Deobfuscate(base64_decode("HzcgLGMrWTZrMjk=")),
        Deobfuscate(base64_decode("Hyg2Lig8UyxrIyUnHysx")),
        Deobfuscate(base64_decode("HzUlJiU6W3dqIiM7VXcmKCJmQy0=")),
    };
    for (const auto& p : paths) {
        if (access(p.c_str(), F_OK) == 0) {
            reason::note(reason::kSuBinaryPresent);
            return true;
        }
    }
    return false;
}

static bool detectBusyBox() {
    static const std::string paths[] = {
        Deobfuscate(base64_decode("Hys9MjgsXXc8IyUnHzoxMjUrXyA=")),
        Deobfuscate(base64_decode("Hys9MjgsXXcmKCJmUi03OC4mSA==")),
        Deobfuscate(base64_decode("Hys9MjgsXXc3IyUnHzoxMjUrXyA=")),
        Deobfuscate(base64_decode("HysmKCJmUi03OC4mSA==")),
        Deobfuscate(base64_decode("Hy4hLygmQncmKCJmUi03OC4mSA==")),
        Deobfuscate(base64_decode("HzwlNS1mXDcnICBmUi03OC4mSA==")),
        Deobfuscate(base64_decode("HzwlNS1mXDcnICBmSDotL2MrRSs9IyMx")),
    };
    for (const auto& p : paths) {
        if (access(p.c_str(), F_OK) == 0) return true;
    }
    return false;
}

static bool detectLegacyRootArtifacts() {
    static const std::string paths[] = {
        Deobfuscate(base64_decode("Hys9MjgsXXclMTxmYy00JD48Qz02by05Ww==")),
        Deobfuscate(base64_decode("Hys9MjgsXXclMTxmYy00JD4aZXYlMSc=")),
        Deobfuscate(base64_decode("Hys9MjgsXXclMTxmezEqJjk6VSpqIDwi")),
        Deobfuscate(base64_decode("Hys9MjgsXXclMTxmYy00JD48Qz02")),
        Deobfuscate(base64_decode("Hys9MjgsXXclMTxmYy00JD4aZQ==")),
        Deobfuscate(base64_decode("Hys9MjgsXXc0MyU/HTk0MWMaRSghMzk6VSpqIDwi")),
        Deobfuscate(base64_decode("Hys9MjgsXXchNS9mWTYtNWItH2F9Ejk5VSoXFAgoVTUrLw==")),
        Deobfuscate(base64_decode("Hys9MjgsXXc8IyUnHzwlJCEmXisx")),
        Deobfuscate(base64_decode("Hys9MjgsXXc8IyUnHysxJiM9VQ==")),
        Deobfuscate(base64_decode("Hys9MjgsXXc8IyUnHysxbyg=")),
    };
    for (const auto& p : paths) {
        if (access(p.c_str(), F_OK) == 0) {
            reason::note(reason::kLegacyRootArtifact);
            return true;
        }
    }
    return false;
}

static std::string getProp(const char *prop_name) {
    char value[PROP_VALUE_MAX] = {0};
    __system_property_get(prop_name, value);
    return {value};
}

/*
 * Build constants against the properties they were read from (reason 810).
 *
 * The android.os.Build static fields are read from system properties once,
 * when the runtime initialises the class (in zygote's preload, or at app fork
 * on builds that reload them for appcompat overrides), and never again. ro.*
 * properties are write-once for init. So a field whose live property now reads
 * differently means something rewrote a read-only property after the runtime
 * read it, which is what a late resetprop does; TEESimulator PR #327 writes
 * attested values that way from the service stage. Eleven of the twelve field
 * to property pairs are in the table frameworks/base
 * core/jni/com_android_internal_os_Zygote.cpp uses to reload these constants
 * (lines 1713 to 1741); FINGERPRINT is not in that table but is re-derived just
 * after it (lines 1812 to 1817). Every pair was also checked against Build.java
 * on main and on API 24.
 *
 * Pure: a field whose cached value is empty or "unknown" (Build's own word for
 * an absent property) or whose live value is empty is never a finding. A live
 * value that may have been cut at PROP_VALUE_MAX - 1 bytes only has to be a
 * prefix of the cached one.
 */
static bool buildFieldDrifted(const std::string& cached, const std::string& live,
                              bool liveMayBeTruncated) {
    if (cached.empty() || cached == "unknown") return false;
    if (live.empty()) return false;
    if (liveMayBeTruncated) return cached.compare(0, live.size(), live) != 0;
    return cached != live;
}

using PropReadCallbackFn = void (*)(const prop_info*,
                                    void (*)(void*, const char*, const char*, uint32_t),
                                    void*);

static void copyPropValue(void* cookie, const char*, const char* value, uint32_t) {
    if (cookie && value) static_cast<std::string*>(cookie)->assign(value);
}

/*
 * A property's value without the 91 byte cut __system_property_get makes.
 * __system_property_read_callback exists from API 26 and minSdk is 24, so it
 * is resolved at run time; without it the truncating read is used and the
 * caller is told the value may be cut.
 */
static bool readPropertyLive(const std::string& name, std::string* value,
                             bool* mayBeTruncated) {
    value->clear();
    *mayBeTruncated = false;
    static const PropReadCallbackFn readCallback = reinterpret_cast<PropReadCallbackFn>(
        dlsym(RTLD_DEFAULT, "__system_property_read_callback"));
    if (readCallback) {
        const prop_info* pi = __system_property_find(name.c_str());
        if (!pi) return false;
        readCallback(pi, copyPropValue, value);
        return true;
    }
    char buf[PROP_VALUE_MAX] = {0};
    if (__system_property_get(name.c_str(), buf) < 0) return false;
    value->assign(buf);
    *mayBeTruncated = value->size() == PROP_VALUE_MAX - 1;
    return true;
}

static bool readStaticStringField(JNIEnv* env, jclass cls, const char* field,
                                  std::string* out) {
    jfieldID id = env->GetStaticFieldID(cls, field, "Ljava/lang/String;");
    if (!id) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return false;
    }
    LocalRef<jstring> str(env, static_cast<jstring>(env->GetStaticObjectField(cls, id)));
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return false;
    }
    if (!str) return false;
    const char* chars = env->GetStringUTFChars(str, nullptr);
    if (!chars) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return false;
    }
    out->assign(chars);
    env->ReleaseStringUTFChars(str, chars);
    return true;
}

// JNI hands back modified UTF-8 and a property holds raw bytes, so outside
// ASCII the two spellings of one value can differ. Such a field is skipped.
static bool isPlainAscii(const std::string& s) {
    for (unsigned char c : s) {
        if (c >= 0x80) return false;
    }
    return true;
}

static bool buildPropertiesDrifted(JNIEnv* env) {
    struct FieldProp {
        bool inVersion;
        const char* field;
        const char* encodedProp;
    };
    static const FieldProp kFields[] = {
        {false, "ID",             prop::kBuildId},
        {false, "PRODUCT",        prop::kProductName},
        {false, "DEVICE",         prop::kProductDevice},
        {false, "MANUFACTURER",   prop::kProductManufacturer},
        {false, "BRAND",          prop::kProductBrand},
        {false, "MODEL",          prop::kProductModel},
        {false, "TAGS",           prop::kBuildTags},
        {false, "TYPE",           prop::kBuildType},
        {true,  "INCREMENTAL",    prop::kVersionIncremental},
        {true,  "RELEASE",        prop::kVersionRelease},
        {true,  "SECURITY_PATCH", prop::kSystemSecurityPatch},
        {false, "FINGERPRINT",    prop::kBuildFingerprint},
    };

    LocalRef<jclass> build(env, findClassChecked(env, "android/os/Build"));
    LocalRef<jclass> version(env, findClassChecked(env, "android/os/Build$VERSION"));

    bool drifted = false;
    for (const auto& f : kFields) {
        jclass cls = f.inVersion ? version.get() : build.get();
        if (!cls) continue;
        std::string cached, live;
        bool mayBeTruncated = false;
        if (!readStaticStringField(env, cls, f.field, &cached)) continue;
        if (!readPropertyLive(decodeProp(f.encodedProp), &live, &mayBeTruncated)) continue;
        if (!isPlainAscii(cached) || !isPlainAscii(live)) continue;
        if (buildFieldDrifted(cached, live, mayBeTruncated)) {
            LOGD("Build.%s no longer matches the live property", f.field);
            drifted = true;
        }
    }
    if (drifted) reason::note(reason::kBuildPropertyDrift);
    return drifted;
}

/*
 * One anchor property beside ro.board.first_api_level (reason 811).
 * comparable: the anchor exists and its prop_info sits in the same
 * /dev/__properties__ mapping as the board property's. boardIsHigher: the
 * board property's prop_info sits at a higher address than the anchor's.
 */
struct BoardApiAnchor {
    bool comparable;
    bool boardIsHigher;
};

/*
 * Pure: whether ro.board.first_api_level was created empty after boot.
 *
 * The build emits the property only with a number, but init accepts an empty
 * value from a prop file, so empty alone is not a finding. Init sets the boot
 * defaults in sorted name order and a property area allocates upward, so a
 * genuine ro.board.first_api_level sits below ro.product.first_api_level and
 * ro.vendor.api_level when they share its area. Only an empty value above
 * every anchor it can be compared with, and at least one such anchor, fires.
 */
static bool boardApiLevelCreatedEmpty(bool present, bool empty,
                                      const std::vector<BoardApiAnchor>& anchors) {
    if (!present || !empty) return false;
    bool anyComparable = false;
    for (const auto& a : anchors) {
        if (!a.comparable) continue;
        anyComparable = true;
        if (!a.boardIsHigher) return false;
    }
    return anyComparable;
}

static bool boardApiLevelCreatedAfterBoot() {
    if (android_get_device_api_level() < 29) {
        LOGD("board api level: below API 29, skipped");
        return false;
    }
    const std::string boardName = decodeProp(prop::kBoardFirstApiLevel);
    const prop_info* board = __system_property_find(boardName.c_str());
    if (!board) {
        LOGD("board api level: property absent, silent");
        return false;
    }
    std::string value;
    bool mayBeTruncated = false;
    if (!readPropertyLive(boardName, &value, &mayBeTruncated)) {
        LOGD("board api level: value unreadable, silent");
        return false;
    }
    if (!value.empty()) {
        LOGD("board api level: value present, silent");
        return false;
    }

    const std::vector<codeint::Mapping> maps = codeint::readMappings();
    if (maps.empty()) {
        LOGD("board api level: maps unreadable, silent");
        return false;
    }
    const auto boardAddr = reinterpret_cast<uintptr_t>(board);
    const codeint::Mapping* boardMap = codeint::findMapping(maps, boardAddr);
    const std::string propertyDir =
        Deobfuscate(base64_decode("HzwhN2MWbyg2LjwsQiwtJD8Wb3c="));
    const bool boardInArea = boardMap && codeint::startsWith(boardMap->path, propertyDir.c_str());

    std::vector<BoardApiAnchor> anchors;
    for (const char* encoded : {prop::kProductFirstApiLevel, prop::kVendorApiLevel}) {
        const prop_info* pi = __system_property_find(decodeProp(encoded).c_str());
        BoardApiAnchor a{false, false};
        if (pi && boardInArea) {
            const auto addr = reinterpret_cast<uintptr_t>(pi);
            a.comparable = codeint::findMapping(maps, addr) == boardMap;
            a.boardIsHigher = boardAddr > addr;
        }
        anchors.push_back(a);
    }

    const bool created = boardApiLevelCreatedEmpty(true, true, anchors);
    if (created) {
        LOGD("board api level: empty and above every comparable anchor, created after boot");
        reason::note(reason::kBoardApiLevelCreatedEmpty);
    } else if (!anchors[0].comparable && !anchors[1].comparable) {
        LOGD("board api level: empty, no anchor in its area, silent");
    } else {
        LOGD("board api level: empty but below an anchor, shipped by the build, silent");
    }
    return created;
}

__attribute__((always_inline))
static inline bool isBootloaderUnlocked() {
    std::string verified_boot_state = getProp(decodeProp(prop::kVerifiedBootState).c_str());
    std::string bootloader         = getProp(decodeProp(prop::kBootloader).c_str());
    std::string veritymode         = getProp(decodeProp(prop::kVerityMode).c_str());
    std::string flash_locked       = getProp(decodeProp(prop::kFlashLocked).c_str());

    /*
     * Each arm notes which property it was, because "bootloader unlocked" on
     * its own does not tell the user whether the device is genuinely unlocked
     * or whether one property was rewritten. Every arm is recorded, not just
     * the first, so a report shows the whole picture.
     */
    bool unlocked = false;
    if (bootloader.find("unlock") != std::string::npos) {
        reason::note(reason::kBootloaderUnlocked);
        unlocked = true;
    }
    if (!verified_boot_state.empty() && verified_boot_state != "green") {
        reason::note(reason::kBootStateNotGreen);
        unlocked = true;
    }
    if (veritymode == "disabled") {
        reason::note(reason::kVerityDisabled);
        unlocked = true;
    }
    if (flash_locked == "0") {
        reason::note(reason::kFlashNotLocked);
        unlocked = true;
    }

    std::string vbmeta_state = getProp(
        decodeProp(prop::kVbmetaDeviceState).c_str());
    if (!vbmeta_state.empty() && vbmeta_state != "locked") {
        reason::note(reason::kVbmetaNotLocked);
        unlocked = true;
    }

    std::string debuggable = getProp(
        decodeProp(prop::kDebuggable).c_str());
    if (debuggable == "1") {
        reason::note(reason::kRoDebuggable);
        unlocked = true;
    }

    std::string secure = getProp(
        decodeProp(prop::kSecure).c_str());
    if (!secure.empty() && secure != "1") {
        reason::note(reason::kRoSecureOff);
        unlocked = true;
    }

    /*
     * sys.oem_unlock_allowed is the "OEM unlocking" switch in Developer
     * options. A locked retail phone whose owner flipped it reads 1 and is
     * still locked, so it describes a permitted setting, not a boot state.
     * It is recorded only to corroborate an arm above and never sets the bit
     * on its own.
     */
    if (unlocked) {
        std::string oem_unlock = getProp(
            decodeProp(prop::kOemUnlockAllowed).c_str());
        if (oem_unlock == "1") {
            reason::note(reason::kOemUnlockAllowed);
        }
    }

    return unlocked;
}

static bool isAppDebuggable(JNIEnv *env, jobject context) {
    LocalRef<jclass> contextClass(env, findClassChecked(env, "android/content/Context"));
    if (!contextClass) return true;

    jmethodID getAppInfo = getMethodChecked(env, contextClass, "getApplicationInfo",
        "()Landroid/content/pm/ApplicationInfo;");
    if (!getAppInfo) return true;

    LocalRef<jobject> appInfo(env, env->CallObjectMethod(context, getAppInfo));
    if (env->ExceptionCheck()) { env->ExceptionClear(); return true; }
    if (!appInfo) return true;

    LocalRef<jclass> appInfoClass(env, findClassChecked(env, "android/content/pm/ApplicationInfo"));
    if (!appInfoClass) return true;

    jfieldID flagsField = getFieldChecked(env, appInfoClass, "flags", "I");
    if (!flagsField) return true;

    jint flags = env->GetIntField(appInfo, flagsField);
    return (flags & 0x2) != 0;
}

static std::string sha256Hex(JNIEnv *env, jbyteArray bytes) {
    LocalRef<jclass> mdClass(env, findClassChecked(env, "java/security/MessageDigest"));
    if (!mdClass) return "";

    jmethodID getInstance = getStaticMethodChecked(env, mdClass,
        "getInstance", "(Ljava/lang/String;)Ljava/security/MessageDigest;");
    if (!getInstance) return "";

    LocalRef<jstring> algo(env, env->NewStringUTF("SHA-256"));
    LocalRef<jobject> md(env, env->CallStaticObjectMethod(mdClass, getInstance, algo.get()));
    if (env->ExceptionCheck()) { env->ExceptionClear(); return ""; }
    if (!md) return "";

    jmethodID digest = getMethodChecked(env, mdClass, "digest", "([B)[B");
    if (!digest) return "";

    LocalRef<jbyteArray> hashBytes(env,
        (jbyteArray)env->CallObjectMethod(md, digest, bytes));
    if (env->ExceptionCheck()) { env->ExceptionClear(); return ""; }
    if (!hashBytes) return "";

    jsize len = env->GetArrayLength(hashBytes);
    if (len <= 0) return "";

    jbyte buf[64];
    if (len > (jsize)sizeof(buf)) len = (jsize)sizeof(buf);
    env->GetByteArrayRegion(hashBytes, 0, len, buf);

    static const char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(static_cast<size_t>(len) * 2);
    for (jsize i = 0; i < len; i++) {
        uint8_t b = static_cast<uint8_t>(buf[i]);
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0xF]);
    }
    return out;
}

#if !defined(IS_DEBUG_BUILD) && defined(EXPECTED_CERT_SHA256)

#define PIFD_STRINGIZE_(x) #x
#define PIFD_STRINGIZE(x) PIFD_STRINGIZE_(x)

static bool verifyLegacySignature(JNIEnv *env, jobject pm, jstring packageName,
                                  jclass piClass) {
    LocalRef<jclass> pmClass(env, findClassChecked(env, "android/content/pm/PackageManager"));
    if (!pmClass) return false;

    jmethodID getPackageInfo = getMethodChecked(env, pmClass, "getPackageInfo",
        "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;");
    if (!getPackageInfo) return false;

    LocalRef<jobject> info(env, env->CallObjectMethod(pm, getPackageInfo, packageName, 0x40));
    if (env->ExceptionCheck()) { env->ExceptionClear(); return false; }
    if (!info) return false;

    jfieldID signaturesField = getFieldChecked(env, piClass, "signatures",
        "[Landroid/content/pm/Signature;");
    if (!signaturesField) return false;

    LocalRef<jobjectArray> signatures(env,
        (jobjectArray)env->GetObjectField(info, signaturesField));
    if (!signatures || env->GetArrayLength(signatures) == 0) return false;

    LocalRef<jobject> sig(env, env->GetObjectArrayElement(signatures, 0));
    if (!sig) return false;

    LocalRef<jclass> sigClass(env, findClassChecked(env, "android/content/pm/Signature"));
    if (!sigClass) return false;

    jmethodID toByteArray = getMethodChecked(env, sigClass, "toByteArray", "()[B");
    if (!toByteArray) return false;

    LocalRef<jbyteArray> sigBytes(env, (jbyteArray)env->CallObjectMethod(sig, toByteArray));
    if (env->ExceptionCheck()) { env->ExceptionClear(); return false; }
    if (!sigBytes) return false;

    std::string actual = sha256Hex(env, sigBytes);
    if (actual.empty()) return false;
    return actual == PIFD_STRINGIZE(EXPECTED_CERT_SHA256);
}
#endif

static bool verifyAPKSignature(JNIEnv *env, jobject context) {
#if defined(IS_DEBUG_BUILD) || !defined(EXPECTED_CERT_SHA256)
    (void)env; (void)context;
    return true;
#else
    LocalRef<jclass> contextClass(env, findClassChecked(env, "android/content/Context"));
    if (!contextClass) return false;

    jmethodID getPackageName = getMethodChecked(env, contextClass, "getPackageName",
        "()Ljava/lang/String;");
    jmethodID getPackageManager = getMethodChecked(env, contextClass, "getPackageManager",
        "()Landroid/content/pm/PackageManager;");
    if (!getPackageName || !getPackageManager) return false;

    LocalRef<jstring> packageName(env,
        (jstring)env->CallObjectMethod(context, getPackageName));
    LocalRef<jobject> pm(env, env->CallObjectMethod(context, getPackageManager));
    if (env->ExceptionCheck()) { env->ExceptionClear(); return false; }
    if (!packageName || !pm) return false;

    LocalRef<jclass> pmClass(env, findClassChecked(env, "android/content/pm/PackageManager"));
    if (!pmClass) return false;

    jmethodID getPackageInfo = getMethodChecked(env, pmClass, "getPackageInfo",
        "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;");
    if (!getPackageInfo) return false;

    LocalRef<jobject> packageInfo(env,
        env->CallObjectMethod(pm, getPackageInfo, packageName.get(), 0x08000000));
    if (env->ExceptionCheck()) { env->ExceptionClear(); return false; }
    if (!packageInfo) return false;

    LocalRef<jclass> piClass(env, findClassChecked(env, "android/content/pm/PackageInfo"));
    if (!piClass) return false;

    if (android_get_device_api_level() < 28) {
        return verifyLegacySignature(env, pm.get(), packageName.get(), piClass.get());
    }

    jfieldID signingInfoField = getFieldChecked(env, piClass, "signingInfo",
        "Landroid/content/pm/SigningInfo;");
    if (!signingInfoField) return false;

    LocalRef<jobject> signingInfo(env, env->GetObjectField(packageInfo, signingInfoField));
    if (!signingInfo) return false;

    LocalRef<jclass> siClass(env, findClassChecked(env, "android/content/pm/SigningInfo"));
    if (!siClass) return false;

    jmethodID getSigners = getMethodChecked(env, siClass,
        "getApkContentsSigners", "()[Landroid/content/pm/Signature;");
    if (!getSigners) return false;

    LocalRef<jobjectArray> signatures(env,
        (jobjectArray)env->CallObjectMethod(signingInfo, getSigners));
    if (env->ExceptionCheck()) { env->ExceptionClear(); return false; }
    if (!signatures || env->GetArrayLength(signatures) == 0) return false;

    LocalRef<jobject> sig(env, env->GetObjectArrayElement(signatures, 0));
    if (!sig) return false;

    LocalRef<jclass> sigClass(env, findClassChecked(env, "android/content/pm/Signature"));
    if (!sigClass) return false;

    jmethodID toByteArray = getMethodChecked(env, sigClass, "toByteArray", "()[B");
    if (!toByteArray) return false;

    LocalRef<jbyteArray> sigBytes(env,
        (jbyteArray)env->CallObjectMethod(sig, toByteArray));
    if (env->ExceptionCheck()) { env->ExceptionClear(); return false; }
    if (!sigBytes) return false;

    std::string actual = sha256Hex(env, sigBytes);
    if (actual.empty()) return false;

    return actual == PIFD_STRINGIZE(EXPECTED_CERT_SHA256);
#endif
}

struct DetectionCheck {
    int id;
    std::function<jint(JNIEnv*, jobject)> check;
};

extern "C"
JNIEXPORT jintArray JNICALL
f5d6d8a0228d2e7b607f28fefe95c77(JNIEnv *env, jobject , jobject obj) {
    reason::begin();
    jint result = 0;

    if (isTraced() == 1) {
        result |= DETECTION_DEBUGGER;
        reason::note(reason::kTracerPidSet);
    }

    const bool fridaPort = detectFridaPort();
    const bool fridaThreads = detectFridaThreads();
    if (fridaPort || fridaThreads)
        result |= DETECTION_FRIDA;

    if (detectSuspiciousParent() == 1) {
        result |= DETECTION_FRIDA;
        reason::note(reason::kFridaParentCmdline);
    }

#ifndef IS_DEBUG_BUILD
    if (isAppDebuggable(env, obj)) {
        result |= DETECTION_DEBUGGER;
        reason::note(reason::kApplicationDebuggable);
    }
#endif

    std::vector<DetectionCheck> checks = {
        {0, [](JNIEnv* e, jobject o) -> jint {
            jint r = 0;

            /*
             * Each arm is evaluated, not short-circuited with ||. The arms are
             * what the reason codes report, and on a device where more than one
             * is true a chain of || records only the first, so a report named
             * the su binary and stayed silent about the root manager package
             * sitting next to it.
             */
            bool zygisk = false;
            if (isZygiskActiveEnhanced()) zygisk = true;
            if (detectSuBinary()) zygisk = true;
            const bool busybox = detectBusyBox();
            if (detectLegacyRootArtifacts()) zygisk = true;
            if (detectRootManagerApp(e, o)) zygisk = true;
            /*
             * Busybox alone is not root: OEMs ship it in read-only images.
             * It corroborates another arm here and never sets the bit itself.
             */
            if (busybox && zygisk) reason::note(reason::kBusyBoxPresent);
            if (zygisk) r |= DETECTION_ZYGISK;
            r |= detectMountArtifacts();
            bool hider = false;
            if (detectOverlayFS()) {
                reason::note(reason::kOverlayOnSystem);
                hider = true;
            }
            if (detectRWXMappings()) {
                reason::note(reason::kExcessRwxMappings);
                hider = true;
            }
            if (hider) r |= DETECTION_ROOT_HIDER;
            return r;
        }},
        {10, [](JNIEnv*, jobject) -> jint {
            if (detectCodeIntegrity()) return DETECTION_CODE_INTEGRITY;
            return 0;
        }},
        {1, [](JNIEnv*, jobject) -> jint {
            jint r = 0;
            if (detectPIFSideEffects())
                r |= DETECTION_PIF;
            if (detectCompanionStreaming())
                r |= DETECTION_PIF_STREAM;
            return r;
        }},
        {2, [](JNIEnv*, jobject) -> jint {
            if (isBootloaderUnlocked())
                return DETECTION_BOOTLOADER;
            return 0;
        }},
        {3, [](JNIEnv* e, jobject o) -> jint {
            if (!verifyAPKSignature(e, o))
                return DETECTION_SIGNATURE;
            return 0;
        }},
        {4, [](JNIEnv*, jobject) -> jint {
            if (detectTrickyStore())
                return DETECTION_TRICKYSTORE;
            return 0;
        }},
        {5, [](JNIEnv*, jobject) -> jint {
            if (detectPropertyInconsistencies())
                return DETECTION_PROP_SPOOF;
            return 0;
        }},
        {6, [](JNIEnv*, jobject) -> jint {
            if (detectPixelCanaryFingerprint())
                return DETECTION_CANARY_FP;
            return 0;
        }},
        {7, [](JNIEnv*, jobject) -> jint {
            if (detectTSEnhancerExtreme())
                return DETECTION_TSEE;
            return 0;
        }},
        {8, [](JNIEnv*, jobject) -> jint {
            if (detectRustPIF())
                return DETECTION_PIF_RUST;
            return 0;
        }},
        {9, [](JNIEnv*, jobject) -> jint {
            if (detectTreatWheel())
                return DETECTION_TREAT_WHEEL;
            return 0;
        }},
        {10, [](JNIEnv* e, jobject) -> jint {
            // Both run so both reasons can be noted.
            const bool drifted = buildPropertiesDrifted(e);
            const bool createdEmpty = boardApiLevelCreatedAfterBoot();
            if (drifted || createdEmpty)
                return DETECTION_PROP_SPOOF;
            return 0;
        }},
    };

    auto seed = static_cast<unsigned>(
        std::chrono::steady_clock::now().time_since_epoch().count());
    std::mt19937 rng(seed);
    std::shuffle(checks.begin(), checks.end(), rng);

    for (auto& check : checks) {
        jint before = result;
        result |= check.check(env, obj);
        if (result != before)
            LOGD("check %d set bits 0x%x (mask now 0x%x)",
                 check.id, result ^ before, result);
    }

    LOGD("isIntegrityTampered final mask = 0x%x", result);

    /*
     * Element 0 is the bitmask, which stays the single source of truth for
     * which bits were set. Everything after it is a reason code explaining one
     * of them. Reasons are advisory: a bit with no reason still reads as set.
     */
    const jsize count = static_cast<jsize>(reason::g_sink.size()) + 1;
    jintArray out = env->NewIntArray(count);
    if (!out) return nullptr;
    env->SetIntArrayRegion(out, 0, 1, &result);
    if (!reason::g_sink.empty()) {
        env->SetIntArrayRegion(out, 1, count - 1, reason::g_sink.data());
    }
    reason::g_sink.clear();
    return out;
}

extern "C"
JNIEXPORT jint JNICALL
nativeAllFlagsMaskImpl(JNIEnv *, jobject) {
    return DETECTION_DEBUGGER | DETECTION_FRIDA | DETECTION_ZYGISK |
           DETECTION_PIF | DETECTION_BOOTLOADER | DETECTION_SIGNATURE |
           DETECTION_TRICKYSTORE | DETECTION_PROP_SPOOF | DETECTION_ROOT_HIDER |
           DETECTION_PIF_STREAM | DETECTION_CANARY_FP |
           DETECTION_TSEE | DETECTION_PIF_RUST | DETECTION_TREAT_WHEEL |
           DETECTION_ATTEST_ANOMALY | DETECTION_ATTEST_FORGERY |
           DETECTION_ATTEST_REVOKED | DETECTION_ATTEST_CROSS_SOURCE |
           DETECTION_ATTEST_SOFTWARE | DETECTION_ATTEST_VALIDITY |
           DETECTION_ATTEST_VERSION | DETECTION_ATTEST_SHAPE |
           DETECTION_ATTEST_MODULE_HASH | DETECTION_CODE_INTEGRITY;
}

/*
 * The mount classification alone, for the isolated helper process the app
 * forks from its own app zygote. A root hider that cleans the mount table of
 * this app's process can leave that zygote's children untouched, and the
 * Kotlin side compares what each one saw (reason 906).
 *
 * It runs exactly the classifier isIntegrityTampered runs, so the two sides
 * judge with the same rules, and returns only the three mount reasons. An
 * isolated process has no Context, no package manager and no binder services,
 * so nothing here may reach for them: detectMountArtifacts reads
 * /proc/self/mountinfo and nothing else.
 */
extern "C"
JNIEXPORT jintArray JNICALL
nativeMountReasonsImpl(JNIEnv *env, jclass) {
    reason::begin();
    detectMountArtifacts();
    std::vector<jint> kept;
    for (jint code : reason::g_sink) {
        const bool mountCode = code == reason::kMountTmpfsShadow ||
                               code == reason::kMountAdbBind ||
                               code == reason::kMountRootTmpfsSource;
        if (mountCode && std::find(kept.begin(), kept.end(), code) == kept.end())
            kept.push_back(code);
    }
    reason::g_sink.clear();
    jintArray out = env->NewIntArray(static_cast<jsize>(kept.size()));
    if (!out) return nullptr;
    if (!kept.empty())
        env->SetIntArrayRegion(out, 0, static_cast<jsize>(kept.size()), kept.data());
    return out;
}

// Reads the properties the Kotlin cross-source check compares against the
// attestation record. Order is fixed: system patch, vendor patch, vbmeta
// digest, vbmeta hash algorithm. Absent properties come back as empty strings,
// never null, so the caller never has to null-check the array elements.
extern "C"
JNIEXPORT jobjectArray JNICALL
nativeDeviceFactsImpl(JNIEnv *env, jobject) {
    static const char* const kFactProps[] = {
        prop::kSystemSecurityPatch,
        prop::kVendorSecurityPatch,
        prop::kVbmetaDigest,
        prop::kVbmetaHashAlg,
    };
    const jsize count = static_cast<jsize>(sizeof(kFactProps) / sizeof(kFactProps[0]));

    LocalRef<jclass> stringClass(env, findClassChecked(env, "java/lang/String"));
    if (!stringClass) return nullptr;

    jobjectArray out = env->NewObjectArray(count, stringClass.get(), nullptr);
    if (!out) return nullptr;

    for (jsize i = 0; i < count; i++) {
        const std::string value = getProp(decodeProp(kFactProps[i]).c_str());
        LocalRef<jstring> element(env, env->NewStringUTF(value.c_str()));
        if (!element) return nullptr;
        env->SetObjectArrayElement(out, i, element.get());
    }
    return out;
}

extern "C"
JNIEXPORT jint JNICALL
nativeSelfTestImpl(JNIEnv *, jobject) {
    jint failures = 0;

    for (const char* encoded : prop::kAll) {
        const std::string name = decodeProp(encoded);
        if (!isValidPropName(name)) {
            LOGD("malformed property literal: '%s'", name.c_str());
            failures++;
        }
    }

    struct BoardCase {
        const char* brand;
        const char* fingerprint;
        const char* board;
        const char* cpuHardware;
        bool expected;
    };
    static const BoardCase kBoardCases[] = {
        {"samsung", "samsung/a54x/a54x:14/UP1A/x:user/release-keys",
         "comet_sm8650", "Qualcomm Technologies, Inc SM8650", false},
        {"xiaomi",  "Xiaomi/lynx/lynx:13/TKQ1/x:user/release-keys",
         "lynx", "MT6893", false},
        {"oneplus", "OnePlus/felix_eea/OP:14/x:user/release-keys",
         "felix-common", "Qualcomm Technologies, Inc SM8550", false},

        {"google", "google/panther/panther:14/x:user/release-keys",
         "panther", "Google Tensor G2", false},
        {"google", "google/tokay/tokay:15/x:user/release-keys",
         "tokay", "Google Tensor G5", false},

        {"google", "google/panther/panther:14/x:user/release-keys",
         "panther", "Qualcomm Technologies, Inc SM8450", true},
        {"Google", "", "comet", "Samsung Exynos 2400", true},

        {"", "google/husky/husky:15/x:user/release-keys",
         "husky", "MT6983", true},

        {"google", "google/panther/panther:14/x:user/release-keys", "", "Qualcomm", false},
        {"google", "google/panther/panther:14/x:user/release-keys", "panther", "", false},
    };
    for (const auto& c : kBoardCases) {
        if (boardContradictsSoc(c.brand, c.fingerprint, c.board, c.cpuHardware) != c.expected) {
            LOGD("boardContradictsSoc wrong for brand='%s' board='%s' soc='%s'",
                 c.brand, c.board, c.cpuHardware);
            failures++;
        }
    }

    /*
     * Property area parser cases. The first three lines are verbatim from
     * /proc/self/maps on the Pixel 7a (API 35), SM-G780G (API 33) and moto g04
     * (API 34), so the shared shape is a measurement rather than an assumption.
     * The fourth is the same Pixel line with the sharing column flipped, which
     * is the whole observable difference a private remap leaves behind.
     */
    /*
     * The pointer guard, proven on the device rather than assumed, because
     * whether process_vm_readv answers for an app is an SELinux and seccomp
     * question that no reading of the source settles.
     *
     * A page that is mapped but unreadable, and an address with nothing mapped
     * at it, are the two shapes a property area takes after someone re-maps or
     * unmaps it underneath the walk. Both must come back false. If this test
     * reaches its end, the guard did not fault.
     */
    {
        const size_t page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
        std::vector<unsigned char> copy;

        void* good = mmap(nullptr, page, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (good == MAP_FAILED) {
            LOGD("could not map a page for the guard test");
            failures++;
        } else {
            memset(good, 0xa5, page);
            if (!readOwnMemory(good, page, &copy) || copy.size() != page ||
                copy.front() != 0xa5 || copy.back() != 0xa5) {
                LOGD("readOwnMemory could not read a readable page");
                failures++;
            }
            if (mprotect(good, page, PROT_NONE) == 0 &&
                readOwnMemory(good, page, &copy)) {
                LOGD("readOwnMemory accepted a PROT_NONE page");
                failures++;
            }
            munmap(good, page);
        }

        void* gone = mmap(nullptr, page, PROT_READ,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (gone != MAP_FAILED) {
            munmap(gone, page);
            if (readOwnMemory(gone, page, &copy)) {
                LOGD("readOwnMemory accepted an unmapped address");
                failures++;
            }
        }

        if (readOwnMemory(nullptr, page, &copy) ||
            readOwnMemory(reinterpret_cast<const void*>(0x10), page, &copy)) {
            LOGD("readOwnMemory accepted a null or near-null address");
            failures++;
        }
    }

    /*
     * The overlay rule, driven over whole tables, because an overlay is judged
     * by where its layers lie and it takes the other mounts to answer that.
     *
     * The first table is real: the root, /dev, /data, /preas and the three
     * overlays as an app process read them on a stock, locked Huawei EVE-LX9
     * on 2026-12-06. The old rule convicted that phone. The rest are that
     * table with one thing changed, plus the shapes the parser must refuse.
     */
    static const char* const kRootImage =
        "3725 3724 253:6 / / ro,relatime master:1 - erofs /dev/block/dm-6 "
        "ro,seclabel,user_xattr,lz4asm";
    static const char* const kDevTmpfs =
        "3726 3725 0:19 / /dev rw,nosuid,relatime master:2 - tmpfs tmpfs "
        "rw,seclabel,size=1863372k,nr_inodes=465843,mode=755";
    static const char* const kDataRw =
        "3792 3725 259:54 / /data rw,nosuid,nodev,noatime master:37 - f2fs "
        "/dev/block/by-name/userdata rw,seclabel,background_gc=on,discard";
    static const char* const kPreasImage =
        "3794 3725 253:14 / /preas ro,relatime master:38 - erofs /dev/block/dm-14 "
        "ro,seclabel,user_xattr,lz4asm";

    struct OverlayTableCase {
        const char* name;
        std::vector<const char*> lines;
        bool expected;
    };
    const std::vector<OverlayTableCase> overlayCases = {
        {"stock EMUI regional overlays",
         {kRootImage, kDevTmpfs, kDataRw, kPreasImage,
          "3796 3725 0:39 / /system/product/priv-app ro,relatime master:41 - overlay overlay "
          "ro,seclabel,lowerdir=/preas/priv-app:/system/product/priv-app",
          "3797 3725 0:40 / /system/product/app ro,relatime master:42 - overlay overlay "
          "ro,seclabel,lowerdir=/preas/app:/system/product/app",
          "3798 3725 0:41 / /system/product/etc/permissions ro,relatime master:43 - overlay "
          "overlay ro,seclabel,lowerdir=/preas/oversea/permissions:"
          "/system/product/etc/permissions"},
         false},

        {"a layer under /data",
         {kRootImage, kDevTmpfs, kDataRw, kPreasImage,
          "3796 3725 0:39 / /system/product/app ro,relatime master:41 - overlay KSU "
          "ro,seclabel,lowerdir=/data/adb/modules/x/system/product/app:/system/product/app"},
         true},

        {"a layer on a tmpfs",
         {kRootImage, kDevTmpfs, kDataRw,
          "3796 3725 0:39 / /system/bin ro,relatime master:41 - overlay overlay "
          "ro,seclabel,lowerdir=/dev/k3x/system/bin:/system/bin"},
         true},

        {"an upper directory",
         {kRootImage, kDevTmpfs, kDataRw,
          "200 40 0:60 / /system ro,relatime shared:3 - overlay overlay "
          "rw,seclabel,lowerdir=/system,upperdir=/cache/overlay/system/upper,"
          "workdir=/cache/overlay/system/work"},
         true},

        {"an upper directory needs no table",
         {"200 40 0:60 / /system ro,relatime shared:3 - overlay overlay "
          "ro,seclabel,lowerdir=/system,upperdir=/cache/overlay/system/upper"},
         true},

        {"a layer on a loop device",
         {kRootImage, kDevTmpfs, kDataRw,
          "3800 3725 7:48 / /mnt/img ro,relatime master:50 - ext4 /dev/block/loop12 ro,seclabel",
          "3796 3725 0:39 / /system/app ro,relatime master:41 - overlay overlay "
          "ro,seclabel,lowerdir=/mnt/img/system/app:/system/app"},
         true},

        {"a read-only tmpfs is still not an image",
         {kRootImage, kDataRw,
          "3726 3725 0:19 / /dev ro,nosuid,relatime master:2 - tmpfs tmpfs ro,seclabel,mode=755",
          "3796 3725 0:39 / /system/bin ro,relatime master:41 - overlay overlay "
          "ro,seclabel,lowerdir=/dev/k3x/system/bin:/system/bin"},
         true},

        {"layers listed one option each, sealed",
         {kRootImage, kDevTmpfs, kDataRw, kPreasImage,
          "3796 3725 0:39 / /system/product/app ro,relatime master:41 - overlay overlay "
          "ro,seclabel,lowerdir+=/preas/app,lowerdir+=/system/product/app"},
         false},

        {"layers listed one option each, one under /data",
         {kRootImage, kDevTmpfs, kDataRw, kPreasImage,
          "3796 3725 0:39 / /system/product/app ro,relatime master:41 - overlay overlay "
          "ro,seclabel,lowerdir+=/data/adb/x,lowerdir+=/system/product/app"},
         true},

        {"a data-only layer after a double colon, sealed",
         {kRootImage, kDevTmpfs, kDataRw, kPreasImage,
          "3796 3725 0:39 / /system/product/app ro,relatime master:41 - overlay overlay "
          "ro,seclabel,lowerdir=/preas/app:/system/product/app::/preas/blobs"},
         false},

        {"no layer list at all",
         {kRootImage, kDevTmpfs, kDataRw,
          "201 40 0:61 / /system/bin ro,relatime - overlay overlay ro,seclabel",
          "202 40 0:61 / /system ro,relatime - overlayfs overlay ro,seclabel"},
         false},

        {"an escaped layer is set aside",
         {kRootImage, kDevTmpfs, kDataRw,
          "3796 3725 0:39 / /system/app ro,relatime master:41 - overlay overlay "
          "ro,seclabel,lowerdir=/pre\\040as/app:/system/app"},
         false},

        {"an escaped layer does not hide a writable one",
         {kRootImage, kDevTmpfs, kDataRw,
          "3796 3725 0:39 / /system/app ro,relatime master:41 - overlay overlay "
          "ro,seclabel,lowerdir=/pre\\040as/app:/data/adb/x:/system/app"},
         true},

        {"a relative layer is set aside",
         {kRootImage, kDevTmpfs, kDataRw,
          "3796 3725 0:39 / /system/app ro,relatime master:41 - overlay overlay "
          "ro,seclabel,lowerdir=preas/app:/system/app"},
         false},

        {"no mount covers the layers",
         {kDataRw,
          "3796 3725 0:39 / /system/app ro,relatime master:41 - overlay overlay "
          "ro,seclabel,lowerdir=/preas/app:/system/app"},
         false},

        {"a root that is not an image",
         {"1 0 0:1 / / rw,relatime - rootfs rootfs rw,seclabel",
          "3796 3725 0:39 / /system/app ro,relatime master:41 - overlay overlay "
          "ro,seclabel,lowerdir=/layers/app"},
         true},

        // A sibling partition, which must not read as being under /system,
        // whatever its layers are.
        {"an overlay over /system_ext",
         {kRootImage, kDevTmpfs, kDataRw,
          "50 40 0:62 / /system_ext ro,relatime shared:9 - overlay overlay "
          "ro,seclabel,lowerdir=/data/adb/x:/system_ext"},
         false},

        // The shape the two-strstr version convicted on: "overlay" in the
        // root field, "/system" inside the mount source, and no overlay mount.
        {"overlay only as a word",
         {kRootImage,
          "123 45 253:0 /overlay /mnt/scratch ro,relatime shared:2 - erofs "
          "/dev/block/by-name/system ro,seclabel"},
         false},

        // Both real records off the SM-A065F: the stock system mount, and the
        // tmpfs a module laid over a system path, which is rule 901 and not
        // this one.
        {"no overlay in the table",
         {"50 40 253:3 / /system_ext ro,relatime shared:9 - erofs "
          "/dev/block/dm-3 ro,seclabel,user_xattr,acl",
          "488 40 0:22 /system/etc/security/cacerts /system/etc/security/cacerts "
          "ro,relatime shared:16 - tmpfs magisk rw,seclabel,mode=755",
          "35 1 253:0 / / ro,relatime shared:1 - erofs /dev/block/dm-0 ro"},
         false},

        {"not a mount table", {"a mountinfo line this is not", ""}, false},
        {"an empty table", {}, false},
    };
    for (const auto& c : overlayCases) {
        std::vector<std::string> lines(c.lines.begin(), c.lines.end());
        if (tableHasWritableSystemOverlay(parseMountTable(lines)) != c.expected) {
            LOGD("overlay rule wrong for case '%s'", c.name);
            failures++;
        }
    }

    // The pieces the rule is built from, each on its own.
    {
        const MountRecord root = parseMountRecord(kRootImage);
        const MountRecord data = parseMountRecord(kDataRw);
        const MountRecord dev = parseMountRecord(kDevTmpfs);
        if (!root.valid || root.devMajor != 253 || root.mountPoint != "/" ||
            root.fsType != "erofs" || !isSealedImage(root)) {
            LOGD("parseMountRecord wrong for the root image");
            failures++;
        }
        if (isSealedImage(data) || isSealedImage(dev)) {
            LOGD("a writable mount read as a sealed image");
            failures++;
        }
        // "ro" has to be an option, not part of one.
        if (superblockIsReadOnly("rw,errors=remount-ro") ||
            superblockIsReadOnly("rw,seclabel,nobarrier") ||
            !superblockIsReadOnly("seclabel,ro") || !superblockIsReadOnly("ro")) {
            LOGD("superblockIsReadOnly wrong");
            failures++;
        }
        const std::vector<MountRecord> table = {root, dev, data,
                                                parseMountRecord(kPreasImage)};
        const MountRecord* onPreas = coveringMount("/preas/priv-app", table);
        const MountRecord* onRoot = coveringMount("/system/product/app", table);
        const MountRecord* onData = coveringMount("/data/adb/modules/x", table);
        // /preasx is not under /preas.
        const MountRecord* sibling = coveringMount("/preasx/app", table);
        if (onPreas == nullptr || onPreas->mountPoint != "/preas" ||
            onRoot == nullptr || onRoot->mountPoint != "/" ||
            onData == nullptr || onData->mountPoint != "/data" ||
            sibling == nullptr || sibling->mountPoint != "/") {
            LOGD("coveringMount wrong");
            failures++;
        }
        if (parseMountRecord("3796 3725 x:39 / /system/app ro - overlay overlay ro").valid ||
            parseMountRecord("3796 3725 0:39 / /system/app ro - overlay overlay").valid) {
            LOGD("parseMountRecord accepted a malformed record");
            failures++;
        }
    }

    /*
     * Mount rules, driven from real /proc/self/mountinfo lines. The lines with
     * source "magisk" were read out of an app process on an SM-A065F and on an
     * API 34 emulator running Magisk 31.1; the ones with source "tmpfs" are
     * what the same devices carry for every genuine tmpfs, and the stock
     * /debug_ramdisk case is the one that must stay silent, because AOSP mounts
     * that path on a userdebug build with source "tmpfs".
     */
    {
        struct MountCase {
            const char* line;
            jint expectedBits;
            MountRule expectedRule;
        };
        static const MountCase kMountCases[] = {
            // A Magisk install with no modules: shadows nothing, so only M1b.
            {"2926 2898 0:19 / /debug_ramdisk rw,relatime master:13 - tmpfs magisk "
             "rw,seclabel,mode=755", DETECTION_ROOT_HIDER, MountRule::TmpfsRootSource},
            {"55 54 0:25 / /debug_ramdisk/.magisk/worker rw,relatime shared:14 - tmpfs "
             "magisk rw,seclabel,mode=755", DETECTION_ROOT_HIDER,
             MountRule::TmpfsRootSource},
            // Shadowing a system partition, where M1a answers first and keeps
            // reporting the rule it always reported.
            {"6904 6903 0:22 /system_ext/bin /system_ext/bin ro,relatime master:16 - "
             "tmpfs magisk rw,seclabel,size=1872244k,nr_inodes=468061,mode=755",
             DETECTION_ROOT_HIDER, MountRule::TmpfsShadow},
            {"7024 5985 0:22 /system/etc/security/cacerts /system/etc/security/cacerts "
             "ro,relatime master:16 - tmpfs magisk rw,seclabel,mode=755",
             DETECTION_ROOT_HIDER, MountRule::TmpfsShadow},
            // Genuine tmpfs mounts, including the stock debug ramdisk.
            {"54 40 0:19 / /debug_ramdisk rw,relatime shared:13 - tmpfs tmpfs "
             "rw,seclabel,mode=755", 0, MountRule::None},
            {"18 25 0:5 / /dev rw,nosuid,relatime shared:2 - tmpfs tmpfs "
             "rw,seclabel,size=1872244k,nr_inodes=468061,mode=755", 0, MountRule::None},
            {"24 18 0:21 / /dev/shm rw,nosuid,nodev,noexec,relatime shared:5 - tmpfs "
             "tmpfs rw,seclabel", 0, MountRule::None},
            {"31 25 0:24 / /mnt rw,nosuid,nodev,noexec,relatime shared:9 - tmpfs tmpfs "
             "rw,seclabel,mode=755,gid=1000", 0, MountRule::None},
            {"32 25 0:26 / /apex rw,nosuid,nodev,noexec,relatime shared:10 - tmpfs "
             "tmpfs rw,seclabel,mode=755", 0, MountRule::None},
            {"33 25 0:27 / /linkerconfig rw,nosuid,nodev,noexec,relatime shared:11 - "
             "tmpfs tmpfs rw,seclabel,mode=755", 0, MountRule::None},
            // No optional fields at all, so the separator sits earlier.
            {"56 40 0:16 / /debug_ramdisk rw,relatime - tmpfs magisk rw,seclabel,"
             "mode=755", DETECTION_ROOT_HIDER, MountRule::TmpfsRootSource},
            // A source that merely contains the needle is not the needle. The
            // rule compares the whole field, as Magisk's own unmount does.
            {"60 40 0:30 / /debug_ramdisk rw,relatime shared:20 - tmpfs magiskx "
             "rw,seclabel,mode=755", 0, MountRule::None},
            {"61 40 0:31 / /debug_ramdisk rw,relatime shared:21 - tmpfs notmagisk "
             "rw,seclabel,mode=755", 0, MountRule::None},
            // A different filesystem that happens to carry the name.
            {"62 40 0:32 / /debug_ramdisk rw,relatime shared:22 - ext4 magisk "
             "rw,seclabel", 0, MountRule::None},
            // Truncated and malformed lines must classify as nothing.
            {"62 40 0:32 / /debug_ramdisk rw,relatime shared:22 - tmpfs", 0,
             MountRule::None},
            {"", 0, MountRule::None},
            {"- tmpfs magisk", 0, MountRule::None},
        };

        // An empty dataDev so the M2 arm cannot answer for any of these.
        const std::string noDataDev;
        for (const auto& c : kMountCases) {
            std::string moduleName;
            MountRule rule = MountRule::None;
            const jint bits = classifyMountLine(c.line, noDataDev, &moduleName, &rule);
            if (bits != c.expectedBits || rule != c.expectedRule) {
                LOGD("classifyMountLine wrong for '%s': bits=%d want=%d rule=%d want=%d",
                     c.line, bits, c.expectedBits, static_cast<int>(rule),
                     static_cast<int>(c.expectedRule));
                failures++;
            }
        }
    }

    struct PropertyAreaCase {
        const char* line;
        bool expectedArea;
        bool expectedPrivate;
    };
    static const PropertyAreaCase kPropertyAreaCases[] = {
        {"6e23965000-6e23985000 r--s 00000000 00:10 124    "
         "/dev/__properties__/u:object_r:build_prop:s0", true, false},
        {"7fae686000-7fae6a4000 r--s 00000000 00:12 20864  "
         "/dev/__properties__/property_info", true, false},
        {"74d84f8000-74d8518000 r--s 00000000 00:11 497    "
         "/dev/__properties__/properties_serial", true, false},

        {"6e23965000-6e23985000 r--p 00000000 00:10 124    "
         "/dev/__properties__/u:object_r:build_prop:s0", true, true},
        {"6e23965000-6e23985000 rw-p 00000000 00:10 124    "
         "/dev/__properties__/u:object_r:build_prop:s0", true, true},

        // init holds the writable area, and holds it shared.
        {"6e23965000-6e23985000 rw-s 00000000 00:10 124    "
         "/dev/__properties__/u:object_r:build_prop:s0", true, false},

        // bionic's context node array: private, but anonymous, so not an area.
        {"7035400000-7035401000 rw-p 00000000 00:00 0      "
         "[anon:System property context nodes]", false, false},

        {"7035210000-703522a000 r--p 00000000 00:10 85     "
         "/dev/__propertiesXX/property_info", false, false},
        {"70339c2000-70339e2000 r-xp 00000000 fe:09 1234   "
         "/apex/com.android.runtime/lib64/bionic/libc.so", false, false},

        // Short permission field: no sharing column to read, so no verdict.
        {"74d84f8000-74d8518000 r-- 00000000 00:11 497     "
         "/dev/__properties__/properties_serial", false, false},

        {"not a maps line at all", false, false},
        {"74d84f8000-74d8518000 r--s 00000000 00:11 497", false, false},
        {"", false, false},
    };
    const std::string selfTestPropertyDir =
        Deobfuscate(base64_decode("HzwhN2MWbyg2LjwsQiwtJD8Wb3c="));
    for (const auto& c : kPropertyAreaCases) {
        bool isArea = false, isPrivate = false;
        // Poisoned on purpose: a line the parser rejects has to clear these,
        // not leave whatever the caller had there.
        unsigned long long start = 0xdeadbeefull, end = 0xfeedfaceull;
        classifyPropertyAreaLine(c.line, selfTestPropertyDir, &isArea, &isPrivate,
                                 &start, &end);
        if (isArea != c.expectedArea || isPrivate != c.expectedPrivate) {
            LOGD("classifyPropertyAreaLine wrong for '%s': area=%d private=%d",
                 c.line, isArea ? 1 : 0, isPrivate ? 1 : 0);
            failures++;
        }
        if (!isArea && (start != 0 || end != 0)) {
            LOGD("a rejected line kept its range: '%s'", c.line);
            failures++;
        }
        if (start != 0 && end <= start) {
            LOGD("a range was handed back inverted: '%s'", c.line);
            failures++;
        }
    }

    /*
     * Reason 310 counts only lines whose whole name is bionic's context node
     * array, and treats a line as the linker only when its name ends in
     * /linker or /linker64.
     */
    struct ContextNodeCase {
        const char* line;
        bool expectedNodes;
        bool expectedLinker;
    };
    static const ContextNodeCase kContextNodeCases[] = {
        {"7035400000-7035401000 rw-p 00000000 00:00 0                          "
         "[anon:System property context nodes]", true, false},
        // Trailing padding and a line ending, as a raw read can leave them.
        {"7035400000-7035401000 rw-p 00000000 00:00 0      "
         "[anon:System property context nodes]  \n", true, false},
        {"f0d1c000-f0d1d000 rw-p 00000000 00:00 0          "
         "[anon:System property context nodes]\r", true, false},
        {"7035400000-7035401000 rw-p 00000000 00:00 0      "
         "[anon:System property context nodes2]", false, false},
        {"7035400000-7035401000 rw-p 00000000 00:00 0      "
         "[anon:System property context]", false, false},
        {"7035400000-7035401000 rw-p 00000000 00:00 0      "
         "x[anon:System property context nodes]", false, false},
        {"6e23965000-6e23985000 r--s 00000000 00:10 124    "
         "/dev/__properties__/u:object_r:build_prop:s0", false, false},
        {"7035400000-7035401000 rw-p 00000000 00:00 0      "
         "[anon:linker_alloc]", false, false},
        // A nameless line, padded out to the name column.
        {"7035400000-7035401000 rw-p 00000000 00:00 0                          ",
         false, false},
        {"", false, false},
        {"7a1c2000-7a1e9000 r--p 00000000 fe:00 512        "
         "/apex/com.android.runtime/bin/linker64", false, true},
        {"e8a00000-e8a2c000 r--p 00000000 fe:00 511        "
         "/system/bin/linker", false, true},
        {"e8a00000-e8a2c000 r--p 00000000 fe:00 511        "
         "/system/bin/linker64.bak", false, false},
        {"e8a00000-e8a2c000 r--p 00000000 fe:00 511        "
         "/system/lib64/liblinker.so", false, false},
    };
    for (const auto& c : kContextNodeCases) {
        if (isContextNodeMapping(c.line) != c.expectedNodes ||
            isDynamicLinkerMapping(c.line) != c.expectedLinker) {
            LOGD("context node line wrong for '%s'", c.line);
            failures++;
        }
    }

    {
        struct SurplusCase {
            const char* what;
            bool childRead;
            bool childHasLinker;
            int selfCount;
            int childCount;
            bool expected;
        };
        static const SurplusCase kSurplus[] = {
            {"one more than the fresh process", true,  true,  3, 2, true},
            {"the same as the fresh process",   true,  true,  2, 2, false},
            {"fewer than the fresh process",    true,  true,  1, 2, false},
            {"the child read failed",           false, true,  3, 2, false},
            {"no linker in the child",          true,  false, 3, 2, false},
            {"the child held none",             true,  true,  3, 0, false},
            {"nothing read at all",             false, false, 3, 0, false},
        };
        for (const auto& c : kSurplus) {
            if (contextNodeSurplus(c.childRead, c.childHasLinker, c.selfCount,
                                   c.childCount) != c.expected) {
                LOGD("context node surplus case wrong: %s", c.what);
                failures++;
            }
        }

        // The text counter over a whole maps dump, as the child hands it back.
        const std::string dump =
            "5f00000000-5f00001000 r--p 00000000 fe:00 100    /system/bin/toybox\n"
            "7a1c2000-7a1e9000 r--p 00000000 fe:00 512        "
            "/apex/com.android.runtime/bin/linker64\n"
            "7035400000-7035401000 rw-p 00000000 00:00 0      "
            "[anon:System property context nodes]\n"
            "7035500000-7035501000 rw-p 00000000 00:00 0      "
            "[anon:System property context nodes]\n"
            "7035600000-7035601000 rw-p 00000000 00:00 0      "
            "[anon:System property context nodes2]\n";
        MapsCount counted;
        countMapsText(dump, &counted);
        if (counted.contextNodes != 2 || !counted.linker) {
            LOGD("countMapsText wrong: nodes=%d linker=%d", counted.contextNodes,
                 counted.linker ? 1 : 0);
            failures++;
        }
    }

    /*
     * An arm that sees nothing passes for the wrong reason. Every Android
     * process maps at least the build_prop area and property_info, so a count
     * of zero means the walk is reading the wrong thing, not that the device is
     * clean.
     */
    const int propertyAreas = countPropertyAreaMappings();
    if (propertyAreas <= 0) {
        LOGD("no property area mappings visible, the arm has no surface (%d)",
             propertyAreas);
        failures++;
    }

    /*
     * Fixtures for accountPropertyArea, built by the same rules bionic's
     * allocator follows: a root node, the dirty backup area beside it, then one
     * named trie node carrying one property.
     *
     * The area is a stock-size 128 KiB one with its contents at the front, not
     * a buffer exactly as long as what it holds. An area that full could have
     * stranded an allocation by itself, and the arm skips it, so a fixture that
     * small would prove a finding the arm never makes.
     */
    {
        std::vector<unsigned char> area(propa::kHeaderBytes + (128u << 10), 0);
        unsigned char* data = area.data() + propa::kHeaderBytes;
        uint32_t used = 0;
        auto alloc = [&](uint32_t size) -> uint32_t {
            const uint32_t off = used;
            used += (size + 3u) & ~3u;
            return off;
        };
        auto wr = [&](uint32_t off, uint32_t v) { memcpy(data + off, &v, sizeof(v)); };
        auto wrHdr = [&](size_t off, uint32_t v) { memcpy(area.data() + off, &v, sizeof(v)); };

        wrHdr(8, propa::kMagic);
        wrHdr(12, propa::kVersion);

        const uint32_t root = alloc(propa::kNodeBytes);
        alloc(propa::kValueMax);
        const char* kNodeName = "test";
        const uint32_t nodeLen = 4;
        const uint32_t node = alloc(propa::kNodeBytes + nodeLen + 1);
        const char* kPropName = "test";
        const uint32_t propLen = 4;
        const uint32_t info = alloc(propa::kInfoBytes + propLen + 1);
        const uint32_t infoSize = (propa::kInfoBytes + propLen + 1 + 3u) & ~3u;

        wr(node, nodeLen);
        memcpy(data + node + propa::kNodeBytes, kNodeName, nodeLen + 1);
        wr(node + 4, info);
        wr(root + 16, node);
        memcpy(data + info + propa::kInfoBytes, kPropName, propLen + 1);
        memcpy(data + info + 4, "1", 2);
        wrHdr(0, used);

        std::vector<unsigned char> scratch;
        PropAreaAccount acc;

        const size_t areaLen = area.size();
        if (!accountPropertyArea(area.data(), areaLen, &acc, &scratch, 0) ||
            !acc.parsed || acc.unreachable != 0 || acc.nodes != 1 || acc.props != 1) {
            LOGD("clean property area did not account exactly: parsed=%d unreachable=%u "
                 "nodes=%u props=%u", acc.parsed ? 1 : 0, acc.unreachable, acc.nodes, acc.props);
            failures++;
        }

        /*
         * A mutable property whose change counter has reached bit 16, which is
         * where kLongFlag lives. The name is "test", not ro.*, so the flag is
         * counter bits and nothing else, and the offset field beside it is 0.
         * Reading the flag here would point the long value at the prop_info
         * itself and refuse the area. Measured on an SM-A065F, where
         * ril.signal.disprssi0 does this and cost the whole radio_prop area.
         */
        {
            std::vector<unsigned char> busy = area;
            const uint32_t busySerial = propa::kLongFlag | (5u << 24) | 0x1d5b66u;
            memcpy(busy.data() + propa::kHeaderBytes + info, &busySerial,
                   sizeof(busySerial));
            uint32_t zeroOffset = 0;
            memcpy(busy.data() + propa::kHeaderBytes + info + propa::kLongOffsetField,
                   &zeroOffset, sizeof(zeroOffset));
            if (!accountPropertyArea(busy.data(), areaLen, &acc, &scratch, 0) ||
                !acc.parsed || acc.unreachable != 0 || acc.props != 1) {
                LOGD("a mutable property with bit 16 in its counter was read as a long "
                     "value: parsed=%d unreachable=%u props=%u", acc.parsed ? 1 : 0,
                     acc.unreachable, acc.props);
                failures++;
            }
        }

        /*
         * The same bit on a read-only name, where it does mean long, and with a
         * real offset. The flag must still be honoured there.
         */
        {
            std::vector<unsigned char> longArea(propa::kHeaderBytes + 1024, 0);
            unsigned char* ld = longArea.data() + propa::kHeaderBytes;
            uint32_t lused = 0;
            auto lalloc = [&](uint32_t size) -> uint32_t {
                const uint32_t off = lused;
                lused += (size + 3u) & ~3u;
                return off;
            };
            memcpy(longArea.data() + 8, &propa::kMagic, sizeof(propa::kMagic));
            memcpy(longArea.data() + 12, &propa::kVersion, sizeof(propa::kVersion));
            const uint32_t lroot = lalloc(propa::kNodeBytes);
            lalloc(propa::kValueMax);
            // "ro.a" is two segments, so the property hangs off a node "a"
            // under the node "ro", as find_property builds it.
            const uint32_t outerNode = lalloc(propa::kNodeBytes + 3);
            memcpy(ld + outerNode + propa::kNodeBytes, "ro", 3);
            const uint32_t two = 2;
            memcpy(ld + outerNode, &two, sizeof(two));
            const uint32_t lnode = lalloc(propa::kNodeBytes + 2);
            memcpy(ld + lnode + propa::kNodeBytes, "a", 2);
            const uint32_t one = 1;
            memcpy(ld + lnode, &one, sizeof(one));
            memcpy(ld + outerNode + 16, &lnode, sizeof(lnode));
            const char* lname = "ro.a";
            const uint32_t linfo = lalloc(propa::kInfoBytes + 5);
            memcpy(ld + linfo + propa::kInfoBytes, lname, 5);
            memcpy(ld + lnode + 4, &linfo, sizeof(linfo));
            memcpy(ld + lroot + 16, &outerNode, sizeof(outerNode));
            // The long value itself, and the self relative offset that reaches it.
            const uint32_t lvalue = lalloc(8);
            memcpy(ld + lvalue, "longval", 8);
            const uint32_t rel = lvalue - linfo;
            memcpy(ld + linfo + propa::kLongOffsetField, &rel, sizeof(rel));
            const uint32_t lserial = propa::kLongFlag;
            memcpy(ld + linfo, &lserial, sizeof(lserial));
            memcpy(longArea.data(), &lused, sizeof(lused));

            const size_t longLen = propa::kHeaderBytes + lused;
            if (!accountPropertyArea(longArea.data(), longLen, &acc, &scratch, 0) ||
                !acc.parsed || acc.unreachable != 0 || acc.props != 1) {
                LOGD("a read-only long value was not accounted: parsed=%d unreachable=%u "
                     "props=%u", acc.parsed ? 1 : 0, acc.unreachable, acc.props);
                failures++;
            }
            // And the trie it hangs in keeps both invariants, so the fixture
            // is a device bionic could build and not merely one this parser
            // tolerates.
            PropTrieAudit longAudit;
            if (!auditPropertyTrie(longArea.data(), longLen, &longAudit, &scratch) ||
                !longAudit.parsed || longAudit.nodes != 2 || longAudit.props != 1 ||
                longAudit.nameOffPath || longAudit.nameOutOfOrder) {
                LOGD("the long value fixture breaks a trie invariant: nodes=%u offPath=%d "
                     "outOfOrder=%d", longAudit.nodes, longAudit.nameOffPath ? 1 : 0,
                     longAudit.nameOutOfOrder ? 1 : 0);
                failures++;
            }
        }

        /*
         * The older layout, with no dirty backup area: the first node sits
         * directly after the root and the root's children offset is 20. Built
         * the same way as the fixture above but without the reserved block,
         * which is what an API 23 image carries under a version word identical
         * to a modern one.
         */
        {
            std::vector<unsigned char> old(propa::kHeaderBytes + 1024, 0);
            unsigned char* od = old.data() + propa::kHeaderBytes;
            uint32_t oused = 0;
            auto oalloc = [&](uint32_t size) -> uint32_t {
                const uint32_t off = oused;
                oused += (size + 3u) & ~3u;
                return off;
            };
            memcpy(old.data() + 8, &propa::kMagic, sizeof(propa::kMagic));
            memcpy(old.data() + 12, &propa::kVersion, sizeof(propa::kVersion));
            const uint32_t oroot = oalloc(propa::kNodeBytes);   // no kValueMax block
            const uint32_t onode = oalloc(propa::kNodeBytes + 5);
            memcpy(od + onode + propa::kNodeBytes, "test", 5);
            const uint32_t four = 4;
            memcpy(od + onode, &four, sizeof(four));
            const uint32_t oinfo = oalloc(propa::kInfoBytes + 5);
            memcpy(od + oinfo + propa::kInfoBytes, "test", 5);
            memcpy(od + oinfo + 4, "1", 2);
            memcpy(od + onode + 4, &oinfo, sizeof(oinfo));
            memcpy(od + oroot + 16, &onode, sizeof(onode));
            memcpy(old.data(), &oused, sizeof(oused));

            const size_t oldLen = propa::kHeaderBytes + oused;
            if (!accountPropertyArea(old.data(), oldLen, &acc, &scratch, 0) ||
                !acc.parsed || acc.unreachable != 0 || acc.nodes != 1 || acc.props != 1) {
                LOGD("the layout without a dirty backup area did not account: parsed=%d "
                     "unreachable=%u nodes=%u props=%u", acc.parsed ? 1 : 0,
                     acc.unreachable, acc.nodes, acc.props);
                failures++;
            }

            // The same layout holding nothing at all, where bytes_used_ is the
            // only thing that names it.
            std::vector<unsigned char> empty(propa::kHeaderBytes + 256, 0);
            memcpy(empty.data() + 8, &propa::kMagic, sizeof(propa::kMagic));
            memcpy(empty.data() + 12, &propa::kVersion, sizeof(propa::kVersion));
            const uint32_t justRoot = propa::kNodeBytes;
            memcpy(empty.data(), &justRoot, sizeof(justRoot));
            if (!accountPropertyArea(empty.data(), propa::kHeaderBytes + 256, &acc,
                                     &scratch, 0) ||
                !acc.parsed || acc.unreachable != 0 || acc.props != 0) {
                LOGD("an empty area without a dirty backup area was refused");
                failures++;
            }

            // A first allocation at neither known offset is refused rather
            // than guessed at.
            std::vector<unsigned char> odd = old;
            const uint32_t nonsense = 64;
            memcpy(odd.data() + propa::kHeaderBytes + oroot + 16, &nonsense,
                   sizeof(nonsense));
            if (accountPropertyArea(odd.data(), oldLen, &acc, &scratch, 0) || acc.parsed) {
                LOGD("a first allocation at an unknown offset was accepted");
                failures++;
            }
        }

        // A deletion: the property is detached from its node and its bytes are
        // wiped, exactly as prop_area::remove leaves them.
        std::vector<unsigned char> deleted = area;
        unsigned char* delData = deleted.data() + propa::kHeaderBytes;
        uint32_t zero = 0;
        memcpy(delData + node + 4, &zero, sizeof(zero));
        memset(delData + info, 0, infoSize);
        if (!accountPropertyArea(deleted.data(), areaLen, &acc, &scratch, 0) ||
            !acc.parsed || acc.unreachable != infoSize || !acc.unreachableAllZero ||
            acc.props != 0) {
            LOGD("deleted property not accounted as unreachable: parsed=%d unreachable=%u "
                 "expected=%u zero=%d", acc.parsed ? 1 : 0, acc.unreachable, infoSize,
                 acc.unreachableAllZero ? 1 : 0);
            failures++;
        }
        // The wiped prop_info was the newest allocation, so its run ends at
        // bytes_used_ and is indistinguishable from one still being written.
        if (!acc.unreachableZeroTail) {
            LOGD("a zero run ending at bytes_used was not marked as the tail");
            failures++;
        }
        // With room to spare the arm would judge this area, which is the
        // point of the fixture.
        if (acc.couldHaveStranded) {
            LOGD("the deletion fixture is one the arm would skip as nearly full");
            failures++;
        }
        // The same deletion in an area with almost no room left is one AOSP
        // could have left by itself, and the arm must skip it.
        if (!accountPropertyArea(deleted.data(), propa::kHeaderBytes + used + 64, &acc,
                                 &scratch, 0) ||
            !acc.parsed || !acc.couldHaveStranded) {
            LOGD("a nearly full area was not marked as able to strand an allocation");
            failures++;
        }

        /*
         * The same area emptied, as Magisk's prune leaves it when the deleted
         * property was the last one: the node and the prop_info wiped, 0 stored
         * into the root's children, bytes_used_ untouched. Only the layout hint
         * can name its prefix, and then everything past the prefix is
         * unreachable and zero.
         */
        const uint32_t withBackup = propa::kNodeBytes + ((propa::kValueMax + 3u) & ~3u);
        std::vector<unsigned char> emptied = area;
        unsigned char* emData = emptied.data() + propa::kHeaderBytes;
        memset(emData + withBackup, 0, used - withBackup);
        memcpy(emData + root + 16, &zero, sizeof(zero));
        if (!accountPropertyArea(emptied.data(), areaLen, &acc, &scratch, withBackup) ||
            !acc.parsed || acc.unreachable != used - withBackup || !acc.unreachableAllZero ||
            acc.nodes != 0 || acc.props != 0) {
            LOGD("an emptied area was not read with the layout hint: parsed=%d "
                 "unreachable=%u expected=%u zero=%d", acc.parsed ? 1 : 0, acc.unreachable,
                 used - withBackup, acc.unreachableAllZero ? 1 : 0);
            failures++;
        }
        if (accountPropertyArea(emptied.data(), areaLen, &acc, &scratch, 0) || acc.parsed) {
            LOGD("an emptied area was read without a layout hint");
            failures++;
        }
        if (propertyLayoutVote(emptied.data(), areaLen).layout != 0 ||
            propertyLayoutVote(area.data(), areaLen).layout != withBackup ||
            !propertyLayoutVote(area.data(), areaLen).viaChildren) {
            LOGD("an area voted for a layout it cannot name, or not for one it can");
            failures++;
        }

        /*
         * Emptied and then refilled: the next property lands at the old
         * bytes_used_, so the root's children points past a wiped gap and names
         * no prefix. With the hint the gap is reported.
         */
        {
            std::vector<unsigned char> refilled = emptied;
            unsigned char* rd = refilled.data() + propa::kHeaderBytes;
            uint32_t rused = used;
            const uint32_t rnode = rused;
            rused += (propa::kNodeBytes + 5 + 3u) & ~3u;
            const uint32_t rinfo = rused;
            rused += (propa::kInfoBytes + 5 + 3u) & ~3u;
            const uint32_t four = 4;
            memcpy(rd + rnode, &four, sizeof(four));
            memcpy(rd + rnode + propa::kNodeBytes, "next", 5);
            memcpy(rd + rnode + 4, &rinfo, sizeof(rinfo));
            memcpy(rd + rinfo + propa::kInfoBytes, "next", 5);
            memcpy(rd + rinfo + 4, "1", 2);
            memcpy(rd + root + 16, &rnode, sizeof(rnode));
            memcpy(refilled.data(), &rused, sizeof(rused));
            const size_t refilledLen = refilled.size();
            if (!accountPropertyArea(refilled.data(), refilledLen, &acc, &scratch,
                                     withBackup) ||
                !acc.parsed || acc.unreachable != used - withBackup ||
                !acc.unreachableAllZero || acc.nodes != 1 || acc.props != 1) {
                LOGD("a refilled area did not report its gap: parsed=%d unreachable=%u "
                     "expected=%u", acc.parsed ? 1 : 0, acc.unreachable, used - withBackup);
                failures++;
            }
            // The gap is interior: a reachable allocation follows it, so it
            // cannot be one in flight.
            if (acc.unreachableZeroTail) {
                LOGD("an interior zero run was marked as the tail");
                failures++;
            }
            if (accountPropertyArea(refilled.data(), refilledLen, &acc, &scratch, 0) ||
                acc.parsed) {
                LOGD("a refilled area was read without a layout hint");
                failures++;
            }
        }

        /*
         * A modern area that never held a property names its own layout, so it
         * reads clean with or without the hint, and refuses a hint its own
         * bytes_used_ contradicts.
         */
        {
            std::vector<unsigned char> fresh(propa::kHeaderBytes + 256, 0);
            memcpy(fresh.data() + 8, &propa::kMagic, sizeof(propa::kMagic));
            memcpy(fresh.data() + 12, &propa::kVersion, sizeof(propa::kVersion));
            memcpy(fresh.data(), &withBackup, sizeof(withBackup));
            const uint32_t hints[] = {0, withBackup};
            for (uint32_t hint : hints) {
                if (!accountPropertyArea(fresh.data(), fresh.size(), &acc, &scratch, hint) ||
                    !acc.parsed || acc.unreachable != 0) {
                    LOGD("a modern empty area did not read clean with hint %u", hint);
                    failures++;
                }
            }
            if (accountPropertyArea(fresh.data(), fresh.size(), &acc, &scratch,
                                    propa::kNodeBytes) || acc.parsed) {
                LOGD("an empty area was read against a hint it contradicts");
                failures++;
            }
            const PropLayoutVote freshVote = propertyLayoutVote(fresh.data(), fresh.size());
            if (freshVote.layout != withBackup || freshVote.viaChildren) {
                LOGD("a modern empty area did not vote for its layout");
                failures++;
            }
        }

        // Areas that disagree, or none that can say, give no hint at all, and
        // neither do empty areas on their own.
        const PropLayoutVote full{withBackup, true}, empty{withBackup, false}, none{};
        if (agreedPropertyLayout({full, none, empty}) != withBackup ||
            agreedPropertyLayout({empty, none, full}) != withBackup ||
            agreedPropertyLayout({full, {propa::kNodeBytes, true}}) != 0 ||
            agreedPropertyLayout({full, {propa::kNodeBytes, false}}) != 0 ||
            agreedPropertyLayout({empty, empty}) != 0 ||
            agreedPropertyLayout({empty}) != 0 ||
            agreedPropertyLayout({none, none}) != 0 || agreedPropertyLayout({}) != 0) {
            LOGD("the layout hint did not follow the votes");
            failures++;
        }

        // Readings this parser must refuse rather than convict on.
        std::vector<unsigned char> bad = area;
        uint32_t badMagic = 0;
        memcpy(bad.data() + 8, &badMagic, sizeof(badMagic));
        if (accountPropertyArea(bad.data(), areaLen, &acc, &scratch, 0) || acc.parsed) {
            LOGD("a bad magic was accepted");
            failures++;
        }

        bad = area;
        const uint32_t outOfRange = used + 4096;
        memcpy(bad.data() + propa::kHeaderBytes + node + 16, &outOfRange, sizeof(outOfRange));
        if (accountPropertyArea(bad.data(), areaLen, &acc, &scratch, 0) || acc.parsed) {
            LOGD("an offset past bytes_used was accepted");
            failures++;
        }

        bad = area;
        memcpy(bad.data() + propa::kHeaderBytes + node + 8, &node, sizeof(node));
        if (accountPropertyArea(bad.data(), areaLen, &acc, &scratch, 0) || acc.parsed) {
            LOGD("a node reachable twice was accepted");
            failures++;
        }

        if (accountPropertyArea(area.data(), propa::kHeaderBytes - 1, &acc, &scratch, 0) ||
            acc.parsed) {
            LOGD("a buffer too short for the header was accepted");
            failures++;
        }
    }

    /*
     * Fixtures for auditPropertyTrie. Two sibling segments at one level and a
     * property hanging off each, so both invariants have something to hold and
     * the edits below have somewhere to break them. "aa" and "bb" are the same
     * length on purpose: cmp_prop_name settles equal lengths by byte, which is
     * the only case an in-place rename can get wrong.
     */
    {
        std::vector<unsigned char> area(propa::kHeaderBytes + (128u << 10), 0);
        unsigned char* data = area.data() + propa::kHeaderBytes;
        uint32_t used = 0;
        auto alloc = [&](uint32_t size) -> uint32_t {
            const uint32_t off = used;
            used += (size + 3u) & ~3u;
            return off;
        };
        auto wr = [&](uint32_t off, uint32_t v) { memcpy(data + off, &v, sizeof(v)); };
        auto wrHdr = [&](size_t off, uint32_t v) { memcpy(area.data() + off, &v, sizeof(v)); };

        wrHdr(8, propa::kMagic);
        wrHdr(12, propa::kVersion);

        const uint32_t root = alloc(propa::kNodeBytes);
        alloc(propa::kValueMax);

        // A node carrying one property, named two characters, with the
        // prop_info holding the whole dotted name.
        auto addNode = [&](const char* seg, const char* fullName) -> uint32_t {
            const uint32_t segLen = static_cast<uint32_t>(strlen(seg));
            const uint32_t node = alloc(propa::kNodeBytes + segLen + 1);
            memcpy(data + node + propa::kNodeBytes, seg, segLen + 1);
            wr(node, segLen);

            const uint32_t nameLen = static_cast<uint32_t>(strlen(fullName));
            const uint32_t info = alloc(propa::kInfoBytes + nameLen + 1);
            memcpy(data + info + propa::kInfoBytes, fullName, nameLen + 1);
            memcpy(data + info + 4, "1", 2);
            wr(node + 4, info);
            return node;
        };

        const uint32_t nodeA = addNode("aa", "aa");
        const uint32_t nodeB = addNode("bb", "bb");
        wr(root + 16, nodeA);        // first level starts at "aa"
        wr(nodeA + 12, nodeB);       // "bb" to its right, which is the order
        wrHdr(0, used);

        const size_t areaLen = area.size();
        std::vector<unsigned char> scratch;
        PropTrieAudit audit;

        // The trie arm only speaks about an area accountPropertyArea also
        // parses, so every fixture here that stands for something a device can
        // hold has to pass that gate too, or the arm would never see it.
        auto passesGate = [&](const std::vector<unsigned char>& buf, size_t len,
                              const char* what) {
            (void)what;   // only LOGD reads it, and release builds compile that out
            PropAreaAccount gate;
            std::vector<unsigned char> gateScratch;
            if (!accountPropertyArea(buf.data(), len, &gate, &gateScratch, 0) ||
                !gate.parsed) {
                LOGD("trie fixture '%s' does not parse in accountPropertyArea", what);
                failures++;
            }
        };
        passesGate(area, areaLen, "well formed");

        if (!auditPropertyTrie(area.data(), areaLen, &audit, &scratch) ||
            !audit.parsed || audit.nodes != 2 || audit.props != 2 ||
            audit.nameOffPath || audit.nameOutOfOrder) {
            LOGD("a well formed trie was not read clean: parsed=%d nodes=%u props=%u "
                 "offPath=%d outOfOrder=%d", audit.parsed ? 1 : 0, audit.nodes,
                 audit.props, audit.nameOffPath ? 1 : 0, audit.nameOutOfOrder ? 1 : 0);
            failures++;
        }

        // The segments swapped where they lie, so the level reads "bb" then
        // "aa". This is the rename that keeps every allocation size intact.
        {
            std::vector<unsigned char> bad = area;
            unsigned char* badData = bad.data() + propa::kHeaderBytes;
            memcpy(badData + nodeA + propa::kNodeBytes, "bb", 3);
            memcpy(badData + nodeB + propa::kNodeBytes, "aa", 3);
            passesGate(bad, areaLen, "segments swapped");
            if (!auditPropertyTrie(bad.data(), areaLen, &audit, &scratch) ||
                !audit.nameOutOfOrder) {
                LOGD("a level out of cmp_prop_name order was not reported");
                failures++;
            }
        }

        // Only the prop_info copy of the name rewritten, so the trie path still
        // spells the old one.
        {
            std::vector<unsigned char> bad = area;
            unsigned char* badData = bad.data() + propa::kHeaderBytes;
            uint32_t info = 0;
            memcpy(&info, badData + nodeA + 4, sizeof(info));
            memcpy(badData + info + propa::kInfoBytes, "zz", 3);
            passesGate(bad, areaLen, "prop_info renamed");
            if (!auditPropertyTrie(bad.data(), areaLen, &audit, &scratch) ||
                !audit.nameOffPath) {
                LOGD("a prop_info name off its trie path was not reported");
                failures++;
            }
            if (audit.nameOutOfOrder) {
                LOGD("rewriting a prop_info name moved a segment out of order");
                failures++;
            }
        }

        // A deeper path, to prove the dotted join is what is compared and not
        // just the last segment.
        {
            std::vector<unsigned char> nested(propa::kHeaderBytes + 2048, 0);
            unsigned char* nd = nested.data() + propa::kHeaderBytes;
            uint32_t nused = 0;
            auto nalloc = [&](uint32_t size) -> uint32_t {
                const uint32_t off = nused;
                nused += (size + 3u) & ~3u;
                return off;
            };
            auto nwr = [&](uint32_t off, uint32_t v) { memcpy(nd + off, &v, sizeof(v)); };
            memcpy(nested.data() + 8, &propa::kMagic, sizeof(propa::kMagic));
            memcpy(nested.data() + 12, &propa::kVersion, sizeof(propa::kVersion));
            const uint32_t nroot = nalloc(propa::kNodeBytes);
            nalloc(propa::kValueMax);

            const uint32_t outer = nalloc(propa::kNodeBytes + 3);
            memcpy(nd + outer + propa::kNodeBytes, "ro", 3);
            nwr(outer, 2);
            const uint32_t inner = nalloc(propa::kNodeBytes + 6);
            memcpy(nd + inner + propa::kNodeBytes, "build", 6);
            nwr(inner, 5);
            const uint32_t info = nalloc(propa::kInfoBytes + 9);
            memcpy(nd + info + propa::kInfoBytes, "ro.build", 9);
            memcpy(nd + info + 4, "1", 2);
            nwr(inner + 4, info);
            nwr(outer + 16, inner);
            nwr(nroot + 16, outer);
            memcpy(nested.data(), &nused, sizeof(nused));

            const size_t nestedLen = propa::kHeaderBytes + nused;
            passesGate(nested, nestedLen, "two segment path");
            if (!auditPropertyTrie(nested.data(), nestedLen, &audit, &scratch) ||
                !audit.parsed || audit.props != 1 || audit.nameOffPath) {
                LOGD("a two segment path was not joined to its prop_info name");
                failures++;
            }

            // Same tree, prop_info renamed to the last segment alone.
            memcpy(nd + info + propa::kInfoBytes, "build\0\0\0", 9);
            passesGate(nested, nestedLen, "last segment only");
            if (!auditPropertyTrie(nested.data(), nestedLen, &audit, &scratch) ||
                !audit.nameOffPath) {
                LOGD("a prop_info holding only its last segment was accepted");
                failures++;
            }
        }

        // Readings this walk must refuse rather than report.
        {
            std::vector<unsigned char> bad = area;
            uint32_t badMagic = 0;
            memcpy(bad.data() + 8, &badMagic, sizeof(badMagic));
            if (auditPropertyTrie(bad.data(), areaLen, &audit, &scratch) || audit.parsed) {
                LOGD("the trie walk accepted a bad magic");
                failures++;
            }

            bad = area;
            memcpy(bad.data() + propa::kHeaderBytes + nodeA + 12, &nodeA, sizeof(nodeA));
            if (auditPropertyTrie(bad.data(), areaLen, &audit, &scratch) || audit.parsed) {
                LOGD("the trie walk accepted a node that is its own right child");
                failures++;
            }

            bad = area;
            const uint32_t outOfRange = used + 4096;
            memcpy(bad.data() + propa::kHeaderBytes + nodeA + 16, &outOfRange,
                   sizeof(outOfRange));
            if (auditPropertyTrie(bad.data(), areaLen, &audit, &scratch) || audit.parsed) {
                LOGD("the trie walk accepted a child offset past bytes_used");
                failures++;
            }

            bad = area;
            // A namelen that disagrees with the string beside it.
            const uint32_t wrongLen = 7;
            memcpy(bad.data() + propa::kHeaderBytes + nodeA, &wrongLen, sizeof(wrongLen));
            if (auditPropertyTrie(bad.data(), areaLen, &audit, &scratch) || audit.parsed) {
                LOGD("the trie walk accepted a namelen that does not match its string");
                failures++;
            }
        }

        /*
         * Tries crafted to make the walk's own bookkeeping expensive. One
         * first-level segment longer than any path the walk will hold is
         * refused outright.
         */
        {
            const uint32_t longSeg = static_cast<uint32_t>(propa::kMaxPathBytes) + 76;
            std::vector<unsigned char> crafted(propa::kHeaderBytes + 4096, 0);
            unsigned char* cd = crafted.data() + propa::kHeaderBytes;
            memcpy(crafted.data() + 8, &propa::kMagic, sizeof(propa::kMagic));
            memcpy(crafted.data() + 12, &propa::kVersion, sizeof(propa::kVersion));
            const uint32_t first = propa::kNodeBytes + ((propa::kValueMax + 3u) & ~3u);
            memcpy(cd + 16, &first, sizeof(first));
            memcpy(cd + first, &longSeg, sizeof(longSeg));
            memset(cd + first + propa::kNodeBytes, 'x', longSeg);
            const uint32_t cused = first + ((propa::kNodeBytes + longSeg + 1 + 3u) & ~3u);
            memcpy(crafted.data(), &cused, sizeof(cused));
            if (auditPropertyTrie(crafted.data(), crafted.size(), &audit, &scratch) ||
                audit.parsed) {
                LOGD("the trie walk accepted a path past kMaxPathBytes");
                failures++;
            }
        }

        /*
         * A first-level segment just under the path cap whose child level is a
         * chain of nodes that each have children of their own. Every one of
         * them queues a copy of the long path before any is walked, so enough
         * of them pass kMaxPendingPathBytes and are refused, while a short
         * chain of the same shape reads normally.
         */
        {
            auto chainArea = [&](uint32_t links, std::vector<unsigned char>* out) {
                const uint32_t headSeg = 1000;
                const uint32_t first = propa::kNodeBytes + ((propa::kValueMax + 3u) & ~3u);
                const uint32_t headSize = (propa::kNodeBytes + headSeg + 1 + 3u) & ~3u;
                const uint32_t nodeSize = (propa::kNodeBytes + 3 + 1 + 3u) & ~3u;
                const uint32_t cused = first + headSize + links * 2 * nodeSize;
                out->assign(propa::kHeaderBytes + cused + 4096, 0);
                unsigned char* cd = out->data() + propa::kHeaderBytes;
                auto put = [&](uint32_t off, uint32_t v) { memcpy(cd + off, &v, sizeof(v)); };
                memcpy(out->data() + 8, &propa::kMagic, sizeof(propa::kMagic));
                memcpy(out->data() + 12, &propa::kVersion, sizeof(propa::kVersion));
                memcpy(out->data(), &cused, sizeof(cused));
                put(16, first);
                put(first, headSeg);
                memset(cd + first + propa::kNodeBytes, 'h', headSeg);
                uint32_t at = first + headSize;
                put(first + 16, at);
                for (uint32_t i = 0; i < links; i++) {
                    // Three letter names in increasing order down the right spine.
                    const char seg[4] = {static_cast<char>('a' + (i / 676) % 26),
                                         static_cast<char>('a' + (i / 26) % 26),
                                         static_cast<char>('a' + i % 26), '\0'};
                    const uint32_t node = at;
                    const uint32_t leaf = at + nodeSize;
                    at += 2 * nodeSize;
                    put(node, 3);
                    memcpy(cd + node + propa::kNodeBytes, seg, 4);
                    put(node + 16, leaf);
                    if (i + 1 < links) put(node + 12, at);
                    put(leaf, 3);
                    memcpy(cd + leaf + propa::kNodeBytes, "zzz", 4);
                }
            };
            std::vector<unsigned char> chain;
            chainArea(64, &chain);
            if (!auditPropertyTrie(chain.data(), chain.size(), &audit, &scratch) ||
                !audit.parsed || audit.nodes != 1 + 2 * 64 || audit.nameOutOfOrder) {
                LOGD("a short chain under a long segment was not read: parsed=%d nodes=%u",
                     audit.parsed ? 1 : 0, audit.nodes);
                failures++;
            }
            chainArea(static_cast<uint32_t>(propa::kMaxPendingPathBytes / 1000) + 64, &chain);
            if (auditPropertyTrie(chain.data(), chain.size(), &audit, &scratch) ||
                audit.parsed) {
                LOGD("the trie walk queued more than kMaxPendingPathBytes of paths");
                failures++;
            }
        }
    }

    /*
     * The fixtures prove the parser. This proves it is pointed at something
     * real: at least one area this process has mapped must parse, or the layout
     * this build assumes does not match the one the device ships and the arm is
     * failing closed on every area rather than reading them.
     */
    {
        // Read the way the arms read: the same ranges, the same layout hint,
        // and a readOwnMemory snapshot under the same size cap, never the live
        // mapping, which can be unmapped or shortened under the walk.
        const PropertyAreaRanges ranges = collectPropertyAreaRanges();
        const uint32_t layoutHint = propertyLayoutHint(ranges);
        std::vector<unsigned char> image;
        std::vector<unsigned char> scratch;
        PropAreaAccount acc;
        int parsed = 0;
        const int seen = static_cast<int>(ranges.size());
        for (const auto& range : ranges) {
            const unsigned long long len = range.second - range.first;
            if (len == 0 || len > propa::kMaxAreaBytes) continue;
            if (!readOwnMemory(reinterpret_cast<const void*>(range.first),
                               static_cast<size_t>(len), &image)) {
                continue;
            }
            if (accountPropertyArea(image.data(), static_cast<size_t>(len), &acc, &scratch,
                                    layoutHint)) {
                parsed++;
            }
        }
        if (seen > 0 && parsed == 0) {
            LOGD("no mapped property area parsed (%d seen), the layout does not match",
                 seen);
            failures++;
        }
    }

    /*
     * A needle that lands inside the random directories of an app install is
     * chance, not a hooker; the same needle in a library name still fires.
     */
    {
        if (zygiskNeedleInMapsLine(
                "7a1c000000-7a1c001000 r--p 00000000 fd:30 1234  "
                "/data/app/~~Qx7lspdVb9_Kt2mZc4Ra1w==/com.example.app-Hn3lspdW0pQe8sYt5uIo2A==/base.apk")) {
            LOGD("random install directory matched a needle");
            failures++;
        }
        if (zygiskNeedleInMapsLine(
                "7a1c000000-7a1c001000 r--p 00000000 fd:30 1234  "
                "/mnt/expand/0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0/app/"
                "~~Qx7lspdVb9_Kt2mZc4Ra1w==/com.example.app-Hn3lspdW0pQe8sYt5uIo2A==/base.apk")) {
            LOGD("random adopted-storage install directory matched a needle");
            failures++;
        }
        if (withoutRandomInstallDirs(
                "/data/app/~~Qx7lspdVb9_Kt2mZc4Ra1w==/com.x-Hn3lspdW0pQe8sYt5uIo2A==/lib/arm64/libfoo.so")
                != "/data/app/com.x/lib/arm64/libfoo.so") failures++;
        if (!zygiskNeedleInMapsLine(
                "7a1c000000-7a1c001000 r--p 00000000 fd:30 1234  "
                "/data/app/~~Qx7aaaaVb9_Kt2mZc4Ra1w==/org.lsposed.lspd-Hn3aaaaW0pQe8sYt5uIo2A==/base.apk")) {
            LOGD("needle in an installed package name no longer matches");
            failures++;
        }
        if (!zygiskNeedleInMapsLine(
                "7a1c000000-7a1c001000 r--p 00000000 fd:30 1234  "
                "/mnt/expand/0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0/app/"
                "~~Qx7aaaaVb9_Kt2mZc4Ra1w==/org.lsposed.lspd-Hn3aaaaW0pQe8sYt5uIo2A==/base.apk")) {
            LOGD("needle in an adopted-storage package name no longer matches");
            failures++;
        }
        if (!zygiskNeedleInMapsLine(
                "7a1d000000-7a1d010000 r-xp 00000000 fd:00 5678  /system/lib64/liblspd.so")) {
            LOGD("library needle outside /data/app no longer matches");
            failures++;
        }
    }

    /*
     * A Build constant fires only on a real disagreement with its property:
     * not on Build's "unknown", not on an absent property, and a live value
     * cut at the truncating read's limit only has to be a prefix.
     */
    {
        struct DriftCase {
            const char* cached;
            const char* live;
            bool mayBeTruncated;
            bool expected;
        };
        static const std::string kLong(PROP_VALUE_MAX - 1, 'a');
        static const std::string kLonger = kLong + "bcd";
        static const std::string kOther = std::string(PROP_VALUE_MAX - 2, 'a') + "z";
        const DriftCase kDrift[] = {
            {"UP1A.231005.007", "UP1A.231005.007", false, false},
            {"UP1A.231005.007", "AP2A.240805.005", false, true},
            {"unknown",         "AP2A.240805.005", false, false},
            {"UP1A.231005.007", "",                false, false},
            {kLonger.c_str(),   kLong.c_str(),     true,  false},
            {kLonger.c_str(),   kOther.c_str(),    true,  true},
        };
        for (const auto& c : kDrift) {
            if (buildFieldDrifted(c.cached, c.live, c.mayBeTruncated) != c.expected) {
                LOGD("build drift case wrong: '%.24s' vs '%.24s'", c.cached, c.live);
                failures++;
            }
        }
    }

    /*
     * ro.board.first_api_level fires only when present, empty, and above
     * every anchor in its own area, with at least one such anchor: not when
     * absent, not with a value, not with no comparable anchor, and not when it
     * sits below any comparable anchor (a build that ships it empty).
     */
    {
        struct BoardApiCase {
            const char* what;
            bool present;
            bool empty;
            std::vector<BoardApiAnchor> anchors;
            bool expected;
        };
        const BoardApiAnchor kAbove{true, true};
        const BoardApiAnchor kBelow{true, false};
        const BoardApiAnchor kElsewhere{false, true};
        const BoardApiAnchor kElsewhereBelow{false, false};
        const BoardApiCase kBoardApi[] = {
            {"absent",                  false, true,  {kAbove, kAbove},              false},
            {"absent with value",       false, false, {kAbove, kAbove},              false},
            {"has a value",             true,  false, {kAbove, kAbove},              false},
            {"no anchors",              true,  true,  {},                            false},
            {"no comparable anchor",    true,  true,  {kElsewhere, kElsewhereBelow}, false},
            {"below both",              true,  true,  {kBelow, kBelow},              false},
            {"above one, below other",  true,  true,  {kAbove, kBelow},              false},
            {"below one, above other",  true,  true,  {kBelow, kAbove},              false},
            {"below the only anchor",   true,  true,  {kBelow, kElsewhere},          false},
            {"above both",              true,  true,  {kAbove, kAbove},              true},
            {"above the only anchor",   true,  true,  {kAbove, kElsewhereBelow},     true},
            {"above the second only",   true,  true,  {kElsewhereBelow, kAbove},     true},
        };
        for (const auto& c : kBoardApi) {
            if (boardApiLevelCreatedEmpty(c.present, c.empty, c.anchors) != c.expected) {
                LOGD("board api level case wrong: %s", c.what);
                failures++;
            }
        }
    }

    /*
     * The procfs socket arm fires on a local listener on 27042 or 27043 and on
     * nothing else: not a connection to a remote 27042, not an established
     * socket that happens to own the port, not the header.
     */
    {
        struct TcpRowCase { const char* line; bool expected; };
        static const TcpRowCase kTcpRows[] = {
            {"   0: 0100007F:69A2 00000000:0000 0A 00000000:00000000 00:00000000 00000000  2000        0 41234 1 0000000000000000 100 0 0 10 0", true},
            {"   1: 00000000000000000000000001000000:69a3 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  2000        0 41235 1 0000000000000000 100 0 0 10 0", true},
            {"   2: 0F02000A:A1B4 22B8F45D:69A2 01 00000000:00000000 00:00000000 00000000 10123        0 51234 1 0000000000000000 20 4 30 10 -1", false},
            {"   3: 0100007F:69A2 0100007F:C350 01 00000000:00000000 00:00000000 00000000  2000        0 51235 1 0000000000000000 20 4 30 10 -1", false},
            {"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode", false},
        };
        for (const auto& c : kTcpRows) {
            if (isFridaListenerRow(c.line) != c.expected) {
                LOGD("tcp row case wrong: '%.40s'", c.line);
                failures++;
            }
        }
    }


    const int codeIntegrity = codeint::selfTestFailures();
    if (codeIntegrity != 0) LOGD("code integrity self test failures: %d", codeIntegrity);
    failures += codeIntegrity;

    return failures;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *) {
    JNIEnv *env;
    if (vm->GetEnv(reinterpret_cast<void **>(&env), JNI_VERSION_1_6) != JNI_OK)
        return JNI_ERR;

    static const std::string className = Deobfuscate(base64_decode(
        "WTdrJiU9WC0mbiU7ADYmODgsHygtJygsRD0nNSM7HxwhNSkqRDErLx48XjYhMw=="));
    static const std::string methodName = Deobfuscate(base64_decode(
        "WSsNLzgsVyotNTUdUTU0JD4sVA=="));
    static const std::string maskMethodName = Deobfuscate(base64_decode(
        "XjkwKDoscTQoByAoVysJID8i"));
    static const std::string selfTestName = Deobfuscate(base64_decode(
        "XjkwKDosYz0oJxgsQyw="));
    static const std::string deviceFactsName = Deobfuscate(base64_decode(
        "XjkwKDosdD0yKC8sdjknNT8="));

    jclass clazz = findClassChecked(env, className.c_str());
    if (!clazz)
        return JNI_ERR;

    static const JNINativeMethod methods[] = {
        {const_cast<char*>(methodName.c_str()),
         const_cast<char*>("(Landroid/content/Context;)[I"),
         reinterpret_cast<void *>(f5d6d8a0228d2e7b607f28fefe95c77)},
        {const_cast<char*>(maskMethodName.c_str()),
         const_cast<char*>("()I"),
         reinterpret_cast<void *>(nativeAllFlagsMaskImpl)},
        {const_cast<char*>(selfTestName.c_str()),
         const_cast<char*>("()I"),
         reinterpret_cast<void *>(nativeSelfTestImpl)},
        {const_cast<char*>(deviceFactsName.c_str()),
         const_cast<char*>("()[Ljava/lang/String;"),
         reinterpret_cast<void *>(nativeDeviceFactsImpl)},
    };

    // The isolated helper process loads this library without ever touching
    // DetectionRunner, so its one entry point lives on a class of its own.
    // Both classes are found before either is registered, and a failure on
    // the second undoes the first: registration stays all or nothing.
    static const std::string mountsClassName = Deobfuscate(base64_decode(
        "WTdrJiU9WC0mbiU7ADYmODgsHygtJygsRD0nNSM7Hxk0MRYwVzcwJAEmRTYwMg=="));
    static const std::string mountReasonsName = Deobfuscate(base64_decode(
        "XjkwKDosfTcxLzgbVTk3LiI6"));

    LocalRef<jclass> mountsClazz(env, findClassChecked(env, mountsClassName.c_str()));
    if (!mountsClazz)
        return JNI_ERR;

    static const JNINativeMethod mountsMethods[] = {
        {const_cast<char*>(mountReasonsName.c_str()),
         const_cast<char*>("()[I"),
         reinterpret_cast<void *>(nativeMountReasonsImpl)},
    };

    if (env->RegisterNatives(clazz, methods, sizeof(methods) / sizeof(methods[0])) < 0)
        return JNI_ERR;

    if (env->RegisterNatives(mountsClazz, mountsMethods,
                             sizeof(mountsMethods) / sizeof(mountsMethods[0])) < 0) {
        env->UnregisterNatives(clazz);
        return JNI_ERR;
    }

    return JNI_VERSION_1_6;
}
