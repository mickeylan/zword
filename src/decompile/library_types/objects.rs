//! Structures a known prototype names that a function keeps in its own
//! frame (semantic bit 115, `PassSet::NAMED_OBJECTS`; used by
//! `named_objects`): their sizes and members, for the targets whose C
//! libraries zword models.
//!
//! The members follow from the documented member lists (the Linux manual
//! pages and the POSIX headers they name, the System V AMD64 psABI for
//! `va_list`, Microsoft Learn for Win32) and natural alignment; no C library
//! or SDK header was used. A type whose members are the library's own
//! (`sigset_t`, `mbstate_t`) has a size and no members: the text reads its
//! bytes by their offsets.
//!
//! The text defines each type it declares an object of, whole and always
//! alike (`Object::definition`), so that it is complete C without the
//! library's headers and two functions never define one name two ways.

use super::known::AbiLayouts;

/// How a member is read as a C value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Unsigned,
    Signed,
    Pointer,
    /// An object of the type with this tag, of which the text only takes
    /// the address.
    Object(&'static str),
}

/// A scalar member, the elements of an array of them, or the bytes of an
/// aggregate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member {
    pub offset: u32,
    /// As C names it from the object: `st_mode`, `st_mtim.tv_sec`.
    pub name: &'static str,
    /// Bytes of one element.
    pub bytes: u32,
    pub kind: Kind,
    pub count: u32,
}

/// The type of one frame object.
#[derive(Debug, PartialEq, Eq)]
pub struct Object {
    pub tag: &'static str,
    pub size: u32,
    /// In address order, without the bytes no member holds.
    pub members: &'static [Member],
    /// The first member shares its bytes with the others, which follow each
    /// other: `LARGE_INTEGER`.
    pub union: bool,
    /// C makes the type an array of one structure, so that its name is
    /// already its address: `va_list` of the System V AMD64 psABI.
    pub array: bool,
    /// The type states its size in its first member, which tells it from a
    /// larger type with the same start (`STARTUPINFOEXW`): the function must
    /// store this size there and no other.
    pub sized: bool,
}

/// The tag [`Target::lookup`] gives `va_list`, which no prototype names by
/// one.
pub const VA_LIST: &str = "__va_list_tag";
const SIGSET: &str = "__sigset_t";
const JMP_BUF: &str = "__jmp_buf_tag";

const fn u(offset: u32, bytes: u32, name: &'static str) -> Member {
    Member {
        offset,
        name,
        bytes,
        kind: Kind::Unsigned,
        count: 1,
    }
}

const fn s(offset: u32, bytes: u32, name: &'static str) -> Member {
    Member {
        kind: Kind::Signed,
        ..u(offset, bytes, name)
    }
}

const fn p(offset: u32, bytes: u32, name: &'static str) -> Member {
    Member {
        kind: Kind::Pointer,
        ..u(offset, bytes, name)
    }
}

/// An object of the type `tag`.
const fn inner(offset: u32, bytes: u32, tag: &'static str, name: &'static str) -> Member {
    Member {
        kind: Kind::Object(tag),
        ..u(offset, bytes, name)
    }
}

/// `count` elements of `size` bytes.
const fn array(offset: u32, size: u32, count: u32, name: &'static str) -> Member {
    Member {
        count,
        ..u(offset, size, name)
    }
}

const fn object(tag: &'static str, size: u32, members: &'static [Member]) -> Object {
    Object {
        tag,
        size,
        members,
        union: false,
        array: false,
        sized: false,
    }
}

const fn union(tag: &'static str, size: u32, members: &'static [Member]) -> Object {
    Object {
        union: true,
        ..object(tag, size, members)
    }
}

const fn sized(tag: &'static str, size: u32, members: &'static [Member]) -> Object {
    Object {
        sized: true,
        ..object(tag, size, members)
    }
}

const STAT: &[Member] = &[
    u(0, 8, "st_dev"),
    u(8, 8, "st_ino"),
    u(16, 8, "st_nlink"),
    u(24, 4, "st_mode"),
    u(28, 4, "st_uid"),
    u(32, 4, "st_gid"),
    u(40, 8, "st_rdev"),
    s(48, 8, "st_size"),
    s(56, 8, "st_blksize"),
    s(64, 8, "st_blocks"),
    s(72, 8, "st_atim.tv_sec"),
    s(80, 8, "st_atim.tv_nsec"),
    s(88, 8, "st_mtim.tv_sec"),
    s(96, 8, "st_mtim.tv_nsec"),
    s(104, 8, "st_ctim.tv_sec"),
    s(112, 8, "st_ctim.tv_nsec"),
];

const UTMP: &[Member] = &[
    s(0, 2, "ut_type"),
    s(4, 4, "ut_pid"),
    array(8, 1, 32, "ut_line"),
    array(40, 1, 4, "ut_id"),
    array(44, 1, 32, "ut_user"),
    array(76, 1, 256, "ut_host"),
    s(332, 2, "ut_exit.e_termination"),
    s(334, 2, "ut_exit.e_exit"),
    s(336, 4, "ut_session"),
    s(340, 4, "ut_tv.tv_sec"),
    s(344, 4, "ut_tv.tv_usec"),
    Member {
        count: 4,
        ..s(348, 4, "ut_addr_v6")
    },
];

const RLIMIT: &[Member] = &[u(0, 8, "rlim_cur"), u(8, 8, "rlim_max")];

/// `regex_t`. Its flags at 56 are bit fields.
const REGEX: &[Member] = &[
    p(0, 8, "buffer"),
    u(8, 8, "allocated"),
    u(16, 8, "used"),
    u(24, 8, "syntax"),
    p(32, 8, "fastmap"),
    p(40, 8, "translate"),
    u(48, 8, "re_nsub"),
];

/// zlib's `z_stream`, whose `uLong` is 8 bytes here.
const Z_STREAM: &[Member] = &[
    p(0, 8, "next_in"),
    u(8, 4, "avail_in"),
    u(16, 8, "total_in"),
    p(24, 8, "next_out"),
    u(32, 4, "avail_out"),
    u(40, 8, "total_out"),
    p(48, 8, "msg"),
    p(56, 8, "state"),
    p(64, 8, "zalloc"),
    p(72, 8, "zfree"),
    p(80, 8, "opaque"),
    s(88, 4, "data_type"),
    u(96, 8, "adler"),
    u(104, 8, "reserved"),
];

/// The GNU C library on x86-64 Linux (LP64).
static LINUX_X64: &[Object] = &[
    object("stat", 144, STAT),
    object("stat64", 144, STAT),
    Object {
        array: true,
        ..object(
            VA_LIST,
            24,
            &[
                u(0, 4, "gp_offset"),
                u(4, 4, "fp_offset"),
                p(8, 8, "overflow_arg_area"),
                p(16, 8, "reg_save_area"),
            ],
        )
    },
    Object {
        array: true,
        ..object(JMP_BUF, 200, &[])
    },
    object("utmp", 384, UTMP),
    object("utmpx", 384, UTMP),
    object("re_pattern_buffer", 64, REGEX),
    object("z_stream_s", 112, Z_STREAM),
    object("__mbstate_t", 8, &[]),
    object(SIGSET, 128, &[]),
    object("fd_set", 128, &[]),
    object("timespec", 16, &[s(0, 8, "tv_sec"), s(8, 8, "tv_nsec")]),
    object("timeval", 16, &[s(0, 8, "tv_sec"), s(8, 8, "tv_usec")]),
    object(
        "timezone",
        8,
        &[s(0, 4, "tz_minuteswest"), s(4, 4, "tz_dsttime")],
    ),
    object(
        "itimerval",
        32,
        &[
            s(0, 8, "it_interval.tv_sec"),
            s(8, 8, "it_interval.tv_usec"),
            s(16, 8, "it_value.tv_sec"),
            s(24, 8, "it_value.tv_usec"),
        ],
    ),
    object(
        "itimerspec",
        32,
        &[
            s(0, 8, "it_interval.tv_sec"),
            s(8, 8, "it_interval.tv_nsec"),
            s(16, 8, "it_value.tv_sec"),
            s(24, 8, "it_value.tv_nsec"),
        ],
    ),
    object(
        "tm",
        56,
        &[
            s(0, 4, "tm_sec"),
            s(4, 4, "tm_min"),
            s(8, 4, "tm_hour"),
            s(12, 4, "tm_mday"),
            s(16, 4, "tm_mon"),
            s(20, 4, "tm_year"),
            s(24, 4, "tm_wday"),
            s(28, 4, "tm_yday"),
            s(32, 4, "tm_isdst"),
            s(40, 8, "tm_gmtoff"),
            p(48, 8, "tm_zone"),
        ],
    ),
    object(
        "tms",
        32,
        &[
            s(0, 8, "tms_utime"),
            s(8, 8, "tms_stime"),
            s(16, 8, "tms_cutime"),
            s(24, 8, "tms_cstime"),
        ],
    ),
    object("utimbuf", 16, &[s(0, 8, "actime"), s(8, 8, "modtime")]),
    object(
        "sigaction",
        152,
        &[
            p(0, 8, "sa_handler"),
            inner(8, 128, SIGSET, "sa_mask"),
            s(136, 4, "sa_flags"),
            p(144, 8, "sa_restorer"),
        ],
    ),
    object(
        "termios",
        60,
        &[
            u(0, 4, "c_iflag"),
            u(4, 4, "c_oflag"),
            u(8, 4, "c_cflag"),
            u(12, 4, "c_lflag"),
            u(16, 1, "c_line"),
            array(17, 1, 32, "c_cc"),
            u(52, 4, "c_ispeed"),
            u(56, 4, "c_ospeed"),
        ],
    ),
    object("rlimit", 16, RLIMIT),
    object("rlimit64", 16, RLIMIT),
    object(
        "rusage",
        144,
        &[
            s(0, 8, "ru_utime.tv_sec"),
            s(8, 8, "ru_utime.tv_usec"),
            s(16, 8, "ru_stime.tv_sec"),
            s(24, 8, "ru_stime.tv_usec"),
            s(32, 8, "ru_maxrss"),
            s(40, 8, "ru_ixrss"),
            s(48, 8, "ru_idrss"),
            s(56, 8, "ru_isrss"),
            s(64, 8, "ru_minflt"),
            s(72, 8, "ru_majflt"),
            s(80, 8, "ru_nswap"),
            s(88, 8, "ru_inblock"),
            s(96, 8, "ru_oublock"),
            s(104, 8, "ru_msgsnd"),
            s(112, 8, "ru_msgrcv"),
            s(120, 8, "ru_nsignals"),
            s(128, 8, "ru_nvcsw"),
            s(136, 8, "ru_nivcsw"),
        ],
    ),
    object(
        "utsname",
        390,
        &[
            array(0, 1, 65, "sysname"),
            array(65, 1, 65, "nodename"),
            array(130, 1, 65, "release"),
            array(195, 1, 65, "version"),
            array(260, 1, 65, "machine"),
        ],
    ),
    object(
        "statvfs",
        112,
        &[
            u(0, 8, "f_bsize"),
            u(8, 8, "f_frsize"),
            u(16, 8, "f_blocks"),
            u(24, 8, "f_bfree"),
            u(32, 8, "f_bavail"),
            u(40, 8, "f_files"),
            u(48, 8, "f_ffree"),
            u(56, 8, "f_favail"),
            u(64, 8, "f_fsid"),
            u(72, 8, "f_flag"),
            u(80, 8, "f_namemax"),
        ],
    ),
    object(
        "statfs",
        120,
        &[
            s(0, 8, "f_type"),
            s(8, 8, "f_bsize"),
            u(16, 8, "f_blocks"),
            u(24, 8, "f_bfree"),
            u(32, 8, "f_bavail"),
            u(40, 8, "f_files"),
            u(48, 8, "f_ffree"),
            s(64, 8, "f_namelen"),
            s(72, 8, "f_frsize"),
            s(80, 8, "f_flags"),
        ],
    ),
    object(
        "sysinfo",
        112,
        &[
            s(0, 8, "uptime"),
            array(8, 8, 3, "loads"),
            u(32, 8, "totalram"),
            u(40, 8, "freeram"),
            u(48, 8, "sharedram"),
            u(56, 8, "bufferram"),
            u(64, 8, "totalswap"),
            u(72, 8, "freeswap"),
            u(80, 2, "procs"),
            u(88, 8, "totalhigh"),
            u(96, 8, "freehigh"),
            u(104, 4, "mem_unit"),
        ],
    ),
    object(
        "addrinfo",
        48,
        &[
            s(0, 4, "ai_flags"),
            s(4, 4, "ai_family"),
            s(8, 4, "ai_socktype"),
            s(12, 4, "ai_protocol"),
            u(16, 4, "ai_addrlen"),
            p(24, 8, "ai_addr"),
            p(32, 8, "ai_canonname"),
            p(40, 8, "ai_next"),
        ],
    ),
    object(
        "msghdr",
        56,
        &[
            p(0, 8, "msg_name"),
            u(8, 4, "msg_namelen"),
            p(16, 8, "msg_iov"),
            u(24, 8, "msg_iovlen"),
            p(32, 8, "msg_control"),
            u(40, 8, "msg_controllen"),
            s(48, 4, "msg_flags"),
        ],
    ),
    object("in_addr", 4, &[u(0, 4, "s_addr")]),
    object(
        "passwd",
        48,
        &[
            p(0, 8, "pw_name"),
            p(8, 8, "pw_passwd"),
            u(16, 4, "pw_uid"),
            u(20, 4, "pw_gid"),
            p(24, 8, "pw_gecos"),
            p(32, 8, "pw_dir"),
            p(40, 8, "pw_shell"),
        ],
    ),
    object(
        "group",
        32,
        &[
            p(0, 8, "gr_name"),
            p(8, 8, "gr_passwd"),
            u(16, 4, "gr_gid"),
            p(24, 8, "gr_mem"),
        ],
    ),
];

const RECT: &[Member] = &[
    s(0, 4, "left"),
    s(4, 4, "top"),
    s(8, 4, "right"),
    s(12, 4, "bottom"),
];

/// The members of `OSVERSIONINFO` before its text.
const VERSION_INFO: [Member; 5] = [
    u(0, 4, "dwOSVersionInfoSize"),
    u(4, 4, "dwMajorVersion"),
    u(8, 4, "dwMinorVersion"),
    u(12, 4, "dwBuildNumber"),
    u(16, 4, "dwPlatformId"),
];

/// `WIN32_FIND_DATA` with characters of `size` bytes.
const fn find_data(size: u32) -> [Member; 13] {
    [
        u(0, 4, "dwFileAttributes"),
        u(4, 4, "ftCreationTime.dwLowDateTime"),
        u(8, 4, "ftCreationTime.dwHighDateTime"),
        u(12, 4, "ftLastAccessTime.dwLowDateTime"),
        u(16, 4, "ftLastAccessTime.dwHighDateTime"),
        u(20, 4, "ftLastWriteTime.dwLowDateTime"),
        u(24, 4, "ftLastWriteTime.dwHighDateTime"),
        u(28, 4, "nFileSizeHigh"),
        u(32, 4, "nFileSizeLow"),
        u(36, 4, "dwReserved0"),
        u(40, 4, "dwReserved1"),
        array(44, size, 260, "cFileName"),
        array(44 + 260 * size, size, 14, "cAlternateFileName"),
    ]
}

const FIND_DATA_A: [Member; 13] = find_data(1);
const FIND_DATA_W: [Member; 13] = find_data(2);

/// Win32 structures without a pointer or handle: alike on 32 and 64 bits.
static WINDOWS: &[Object] = &[
    object("tagRECT", 16, RECT),
    object("_RECTL", 16, RECT),
    object("tagPOINT", 8, &[s(0, 4, "x"), s(4, 4, "y")]),
    object("_POINTL", 8, &[s(0, 4, "x"), s(4, 4, "y")]),
    object("tagSIZE", 8, &[s(0, 4, "cx"), s(4, 4, "cy")]),
    object(
        "_FILETIME",
        8,
        &[u(0, 4, "dwLowDateTime"), u(4, 4, "dwHighDateTime")],
    ),
    object(
        "_SYSTEMTIME",
        16,
        &[
            u(0, 2, "wYear"),
            u(2, 2, "wMonth"),
            u(4, 2, "wDayOfWeek"),
            u(6, 2, "wDay"),
            u(8, 2, "wHour"),
            u(10, 2, "wMinute"),
            u(12, 2, "wSecond"),
            u(14, 2, "wMilliseconds"),
        ],
    ),
    object(
        "_TIME_ZONE_INFORMATION",
        172,
        &[
            s(0, 4, "Bias"),
            array(4, 2, 32, "StandardName"),
            u(68, 2, "StandardDate.wYear"),
            u(70, 2, "StandardDate.wMonth"),
            u(72, 2, "StandardDate.wDayOfWeek"),
            u(74, 2, "StandardDate.wDay"),
            u(76, 2, "StandardDate.wHour"),
            u(78, 2, "StandardDate.wMinute"),
            u(80, 2, "StandardDate.wSecond"),
            u(82, 2, "StandardDate.wMilliseconds"),
            s(84, 4, "StandardBias"),
            array(88, 2, 32, "DaylightName"),
            u(152, 2, "DaylightDate.wYear"),
            u(154, 2, "DaylightDate.wMonth"),
            u(156, 2, "DaylightDate.wDayOfWeek"),
            u(158, 2, "DaylightDate.wDay"),
            u(160, 2, "DaylightDate.wHour"),
            u(162, 2, "DaylightDate.wMinute"),
            u(164, 2, "DaylightDate.wSecond"),
            u(166, 2, "DaylightDate.wMilliseconds"),
            s(168, 4, "DaylightBias"),
        ],
    ),
    object(
        "_GUID",
        16,
        &[
            u(0, 4, "Data1"),
            u(4, 2, "Data2"),
            u(6, 2, "Data3"),
            array(8, 1, 8, "Data4"),
        ],
    ),
    union(
        "_LARGE_INTEGER",
        8,
        &[s(0, 8, "QuadPart"), u(0, 4, "LowPart"), s(4, 4, "HighPart")],
    ),
    union(
        "_ULARGE_INTEGER",
        8,
        &[u(0, 8, "QuadPart"), u(0, 4, "LowPart"), u(4, 4, "HighPart")],
    ),
    sized(
        "_MEMORYSTATUSEX",
        64,
        &[
            u(0, 4, "dwLength"),
            u(4, 4, "dwMemoryLoad"),
            u(8, 8, "ullTotalPhys"),
            u(16, 8, "ullAvailPhys"),
            u(24, 8, "ullTotalPageFile"),
            u(32, 8, "ullAvailPageFile"),
            u(40, 8, "ullTotalVirtual"),
            u(48, 8, "ullAvailVirtual"),
            u(56, 8, "ullAvailExtendedVirtual"),
        ],
    ),
    sized(
        "_OSVERSIONINFOA",
        148,
        &[
            VERSION_INFO[0],
            VERSION_INFO[1],
            VERSION_INFO[2],
            VERSION_INFO[3],
            VERSION_INFO[4],
            array(20, 1, 128, "szCSDVersion"),
        ],
    ),
    sized(
        "_OSVERSIONINFOW",
        276,
        &[
            VERSION_INFO[0],
            VERSION_INFO[1],
            VERSION_INFO[2],
            VERSION_INFO[3],
            VERSION_INFO[4],
            array(20, 2, 128, "szCSDVersion"),
        ],
    ),
    object("_WIN32_FIND_DATAA", 320, &FIND_DATA_A),
    object("_WIN32_FIND_DATAW", 592, &FIND_DATA_W),
    object(
        "_BY_HANDLE_FILE_INFORMATION",
        52,
        &[
            u(0, 4, "dwFileAttributes"),
            u(4, 4, "ftCreationTime.dwLowDateTime"),
            u(8, 4, "ftCreationTime.dwHighDateTime"),
            u(12, 4, "ftLastAccessTime.dwLowDateTime"),
            u(16, 4, "ftLastAccessTime.dwHighDateTime"),
            u(20, 4, "ftLastWriteTime.dwLowDateTime"),
            u(24, 4, "ftLastWriteTime.dwHighDateTime"),
            u(28, 4, "dwVolumeSerialNumber"),
            u(32, 4, "nFileSizeHigh"),
            u(36, 4, "nFileSizeLow"),
            u(40, 4, "nNumberOfLinks"),
            u(44, 4, "nFileIndexHigh"),
            u(48, 4, "nFileIndexLow"),
        ],
    ),
    object(
        "_CONSOLE_SCREEN_BUFFER_INFO",
        22,
        &[
            s(0, 2, "dwSize.X"),
            s(2, 2, "dwSize.Y"),
            s(4, 2, "dwCursorPosition.X"),
            s(6, 2, "dwCursorPosition.Y"),
            u(8, 2, "wAttributes"),
            s(10, 2, "srWindow.Left"),
            s(12, 2, "srWindow.Top"),
            s(14, 2, "srWindow.Right"),
            s(16, 2, "srWindow.Bottom"),
            s(18, 2, "dwMaximumWindowSize.X"),
            s(20, 2, "dwMaximumWindowSize.Y"),
        ],
    ),
    object(
        "tagTEXTMETRICW",
        60,
        &[
            s(0, 4, "tmHeight"),
            s(4, 4, "tmAscent"),
            s(8, 4, "tmDescent"),
            s(12, 4, "tmInternalLeading"),
            s(16, 4, "tmExternalLeading"),
            s(20, 4, "tmAveCharWidth"),
            s(24, 4, "tmMaxCharWidth"),
            s(28, 4, "tmWeight"),
            s(32, 4, "tmOverhang"),
            s(36, 4, "tmDigitizedAspectX"),
            s(40, 4, "tmDigitizedAspectY"),
            u(44, 2, "tmFirstChar"),
            u(46, 2, "tmLastChar"),
            u(48, 2, "tmDefaultChar"),
            u(50, 2, "tmBreakChar"),
            u(52, 1, "tmItalic"),
            u(53, 1, "tmUnderlined"),
            u(54, 1, "tmStruckOut"),
            u(55, 1, "tmPitchAndFamily"),
            u(56, 1, "tmCharSet"),
        ],
    ),
    sized(
        "tagWINDOWPLACEMENT",
        44,
        &[
            u(0, 4, "length"),
            u(4, 4, "flags"),
            u(8, 4, "showCmd"),
            s(12, 4, "ptMinPosition.x"),
            s(16, 4, "ptMinPosition.y"),
            s(20, 4, "ptMaxPosition.x"),
            s(24, 4, "ptMaxPosition.y"),
            s(28, 4, "rcNormalPosition.left"),
            s(32, 4, "rcNormalPosition.top"),
            s(36, 4, "rcNormalPosition.right"),
            s(40, 4, "rcNormalPosition.bottom"),
        ],
    ),
    sized(
        "tagSCROLLINFO",
        28,
        &[
            u(0, 4, "cbSize"),
            u(4, 4, "fMask"),
            s(8, 4, "nMin"),
            s(12, 4, "nMax"),
            u(16, 4, "nPage"),
            s(20, 4, "nPos"),
            s(24, 4, "nTrackPos"),
        ],
    ),
];

const STARTUP64: &[Member] = &[
    u(0, 4, "cb"),
    p(8, 8, "lpReserved"),
    p(16, 8, "lpDesktop"),
    p(24, 8, "lpTitle"),
    u(32, 4, "dwX"),
    u(36, 4, "dwY"),
    u(40, 4, "dwXSize"),
    u(44, 4, "dwYSize"),
    u(48, 4, "dwXCountChars"),
    u(52, 4, "dwYCountChars"),
    u(56, 4, "dwFillAttribute"),
    u(60, 4, "dwFlags"),
    u(64, 2, "wShowWindow"),
    u(66, 2, "cbReserved2"),
    p(72, 8, "lpReserved2"),
    p(80, 8, "hStdInput"),
    p(88, 8, "hStdOutput"),
    p(96, 8, "hStdError"),
];

const WNDCLASSEX64: &[Member] = &[
    u(0, 4, "cbSize"),
    u(4, 4, "style"),
    p(8, 8, "lpfnWndProc"),
    s(16, 4, "cbClsExtra"),
    s(20, 4, "cbWndExtra"),
    p(24, 8, "hInstance"),
    p(32, 8, "hIcon"),
    p(40, 8, "hCursor"),
    p(48, 8, "hbrBackground"),
    p(56, 8, "lpszMenuName"),
    p(64, 8, "lpszClassName"),
    p(72, 8, "hIconSm"),
];

const WNDCLASS64: &[Member] = &[
    u(0, 4, "style"),
    p(8, 8, "lpfnWndProc"),
    s(16, 4, "cbClsExtra"),
    s(20, 4, "cbWndExtra"),
    p(24, 8, "hInstance"),
    p(32, 8, "hIcon"),
    p(40, 8, "hCursor"),
    p(48, 8, "hbrBackground"),
    p(56, 8, "lpszMenuName"),
    p(64, 8, "lpszClassName"),
];

/// Win32 and native structures with pointers of 8 bytes.
static WINDOWS64: &[Object] = &[
    object(
        "tagMSG",
        48,
        &[
            p(0, 8, "hwnd"),
            u(8, 4, "message"),
            u(16, 8, "wParam"),
            s(24, 8, "lParam"),
            u(32, 4, "time"),
            s(36, 4, "pt.x"),
            s(40, 4, "pt.y"),
        ],
    ),
    object(
        "tagPAINTSTRUCT",
        72,
        &[
            p(0, 8, "hdc"),
            s(8, 4, "fErase"),
            s(12, 4, "rcPaint.left"),
            s(16, 4, "rcPaint.top"),
            s(20, 4, "rcPaint.right"),
            s(24, 4, "rcPaint.bottom"),
            s(28, 4, "fRestore"),
            s(32, 4, "fIncUpdate"),
            array(36, 1, 32, "rgbReserved"),
        ],
    ),
    sized("_STARTUPINFOA", 104, STARTUP64),
    sized("_STARTUPINFOW", 104, STARTUP64),
    object(
        "_PROCESS_INFORMATION",
        24,
        &[
            p(0, 8, "hProcess"),
            p(8, 8, "hThread"),
            u(16, 4, "dwProcessId"),
            u(20, 4, "dwThreadId"),
        ],
    ),
    sized(
        "_SECURITY_ATTRIBUTES",
        24,
        &[
            u(0, 4, "nLength"),
            p(8, 8, "lpSecurityDescriptor"),
            s(16, 4, "bInheritHandle"),
        ],
    ),
    object(
        "_OVERLAPPED",
        32,
        &[
            u(0, 8, "Internal"),
            u(8, 8, "InternalHigh"),
            u(16, 4, "Offset"),
            u(20, 4, "OffsetHigh"),
            p(24, 8, "hEvent"),
        ],
    ),
    object(
        "_SYSTEM_INFO",
        48,
        &[
            u(0, 2, "wProcessorArchitecture"),
            u(2, 2, "wReserved"),
            u(4, 4, "dwPageSize"),
            p(8, 8, "lpMinimumApplicationAddress"),
            p(16, 8, "lpMaximumApplicationAddress"),
            u(24, 8, "dwActiveProcessorMask"),
            u(32, 4, "dwNumberOfProcessors"),
            u(36, 4, "dwProcessorType"),
            u(40, 4, "dwAllocationGranularity"),
            u(44, 2, "wProcessorLevel"),
            u(46, 2, "wProcessorRevision"),
        ],
    ),
    object(
        "_MEMORY_BASIC_INFORMATION",
        48,
        &[
            p(0, 8, "BaseAddress"),
            p(8, 8, "AllocationBase"),
            u(16, 4, "AllocationProtect"),
            u(24, 8, "RegionSize"),
            u(32, 4, "State"),
            u(36, 4, "Protect"),
            u(40, 4, "Type"),
        ],
    ),
    sized("tagWNDCLASSEXA", 80, WNDCLASSEX64),
    sized("tagWNDCLASSEXW", 80, WNDCLASSEX64),
    object("tagWNDCLASSA", 72, WNDCLASS64),
    object("tagWNDCLASSW", 72, WNDCLASS64),
    object(
        "_UNICODE_STRING",
        16,
        &[
            u(0, 2, "Length"),
            u(2, 2, "MaximumLength"),
            p(8, 8, "Buffer"),
        ],
    ),
    object(
        "_IO_STATUS_BLOCK",
        16,
        &[s(0, 4, "Status"), u(8, 8, "Information")],
    ),
    sized(
        "_OBJECT_ATTRIBUTES",
        48,
        &[
            u(0, 4, "Length"),
            p(8, 8, "RootDirectory"),
            p(16, 8, "ObjectName"),
            u(24, 4, "Attributes"),
            p(32, 8, "SecurityDescriptor"),
            p(40, 8, "SecurityQualityOfService"),
        ],
    ),
    object(
        "_RTL_CRITICAL_SECTION",
        40,
        &[
            p(0, 8, "DebugInfo"),
            s(8, 4, "LockCount"),
            s(12, 4, "RecursionCount"),
            p(16, 8, "OwningThread"),
            p(24, 8, "LockSemaphore"),
            u(32, 8, "SpinCount"),
        ],
    ),
];

const STARTUP32: &[Member] = &[
    u(0, 4, "cb"),
    p(4, 4, "lpReserved"),
    p(8, 4, "lpDesktop"),
    p(12, 4, "lpTitle"),
    u(16, 4, "dwX"),
    u(20, 4, "dwY"),
    u(24, 4, "dwXSize"),
    u(28, 4, "dwYSize"),
    u(32, 4, "dwXCountChars"),
    u(36, 4, "dwYCountChars"),
    u(40, 4, "dwFillAttribute"),
    u(44, 4, "dwFlags"),
    u(48, 2, "wShowWindow"),
    u(50, 2, "cbReserved2"),
    p(52, 4, "lpReserved2"),
    p(56, 4, "hStdInput"),
    p(60, 4, "hStdOutput"),
    p(64, 4, "hStdError"),
];

const WNDCLASSEX32: &[Member] = &[
    u(0, 4, "cbSize"),
    u(4, 4, "style"),
    p(8, 4, "lpfnWndProc"),
    s(12, 4, "cbClsExtra"),
    s(16, 4, "cbWndExtra"),
    p(20, 4, "hInstance"),
    p(24, 4, "hIcon"),
    p(28, 4, "hCursor"),
    p(32, 4, "hbrBackground"),
    p(36, 4, "lpszMenuName"),
    p(40, 4, "lpszClassName"),
    p(44, 4, "hIconSm"),
];

const WNDCLASS32: &[Member] = &[
    u(0, 4, "style"),
    p(4, 4, "lpfnWndProc"),
    s(8, 4, "cbClsExtra"),
    s(12, 4, "cbWndExtra"),
    p(16, 4, "hInstance"),
    p(20, 4, "hIcon"),
    p(24, 4, "hCursor"),
    p(28, 4, "hbrBackground"),
    p(32, 4, "lpszMenuName"),
    p(36, 4, "lpszClassName"),
];

/// The same structures with pointers of 4 bytes.
static WINDOWS32: &[Object] = &[
    object(
        "tagMSG",
        28,
        &[
            p(0, 4, "hwnd"),
            u(4, 4, "message"),
            u(8, 4, "wParam"),
            s(12, 4, "lParam"),
            u(16, 4, "time"),
            s(20, 4, "pt.x"),
            s(24, 4, "pt.y"),
        ],
    ),
    object(
        "tagPAINTSTRUCT",
        64,
        &[
            p(0, 4, "hdc"),
            s(4, 4, "fErase"),
            s(8, 4, "rcPaint.left"),
            s(12, 4, "rcPaint.top"),
            s(16, 4, "rcPaint.right"),
            s(20, 4, "rcPaint.bottom"),
            s(24, 4, "fRestore"),
            s(28, 4, "fIncUpdate"),
            array(32, 1, 32, "rgbReserved"),
        ],
    ),
    sized("_STARTUPINFOA", 68, STARTUP32),
    sized("_STARTUPINFOW", 68, STARTUP32),
    object(
        "_PROCESS_INFORMATION",
        16,
        &[
            p(0, 4, "hProcess"),
            p(4, 4, "hThread"),
            u(8, 4, "dwProcessId"),
            u(12, 4, "dwThreadId"),
        ],
    ),
    sized(
        "_SECURITY_ATTRIBUTES",
        12,
        &[
            u(0, 4, "nLength"),
            p(4, 4, "lpSecurityDescriptor"),
            s(8, 4, "bInheritHandle"),
        ],
    ),
    object(
        "_OVERLAPPED",
        20,
        &[
            u(0, 4, "Internal"),
            u(4, 4, "InternalHigh"),
            u(8, 4, "Offset"),
            u(12, 4, "OffsetHigh"),
            p(16, 4, "hEvent"),
        ],
    ),
    object(
        "_SYSTEM_INFO",
        36,
        &[
            u(0, 2, "wProcessorArchitecture"),
            u(2, 2, "wReserved"),
            u(4, 4, "dwPageSize"),
            p(8, 4, "lpMinimumApplicationAddress"),
            p(12, 4, "lpMaximumApplicationAddress"),
            u(16, 4, "dwActiveProcessorMask"),
            u(20, 4, "dwNumberOfProcessors"),
            u(24, 4, "dwProcessorType"),
            u(28, 4, "dwAllocationGranularity"),
            u(32, 2, "wProcessorLevel"),
            u(34, 2, "wProcessorRevision"),
        ],
    ),
    object(
        "_MEMORY_BASIC_INFORMATION",
        28,
        &[
            p(0, 4, "BaseAddress"),
            p(4, 4, "AllocationBase"),
            u(8, 4, "AllocationProtect"),
            u(12, 4, "RegionSize"),
            u(16, 4, "State"),
            u(20, 4, "Protect"),
            u(24, 4, "Type"),
        ],
    ),
    sized("tagWNDCLASSEXA", 48, WNDCLASSEX32),
    sized("tagWNDCLASSEXW", 48, WNDCLASSEX32),
    object("tagWNDCLASSA", 40, WNDCLASS32),
    object("tagWNDCLASSW", 40, WNDCLASS32),
    object(
        "_RTL_CRITICAL_SECTION",
        24,
        &[
            p(0, 4, "DebugInfo"),
            s(4, 4, "LockCount"),
            s(8, 4, "RecursionCount"),
            p(12, 4, "OwningThread"),
            p(16, 4, "LockSemaphore"),
            u(20, 4, "SpinCount"),
        ],
    ),
];

/// The targets with a table here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    LinuxX64,
    Windows64,
    /// PE32 for i386.
    Windows32,
}

impl Target {
    pub fn for_image(format: &str, architecture: &str) -> Option<Self> {
        if (format, architecture) == ("pe", "i386") {
            return Some(Self::Windows32);
        }
        match AbiLayouts::for_image(format, architecture)? {
            AbiLayouts::LinuxX64 => Some(Self::LinuxX64),
            AbiLayouts::Windows64 => Some(Self::Windows64),
            AbiLayouts::LinuxArm64 => None,
        }
    }

    /// Every type of the target's tables.
    pub fn objects(self) -> impl Iterator<Item = &'static Object> {
        let tables: [&'static [Object]; 2] = match self {
            Self::LinuxX64 => [LINUX_X64, &[]],
            Self::Windows64 => [WINDOWS, WINDOWS64],
            Self::Windows32 => [WINDOWS, WINDOWS32],
        };
        tables.into_iter().flatten()
    }

    /// The structure or union of a tag.
    pub fn lookup(self, tag: &str) -> Option<&'static Object> {
        self.objects().find(|object| object.tag == tag)
    }
}

/// Tags a prototype spells for any of several structures, to which callers
/// cast the one they pass: the tag says nothing about the object.
pub fn is_generic(tag: &str) -> bool {
    matches!(
        tag,
        "sockaddr" | "cmsghdr" | "tagMONITORINFO" | "tagNMHDR" | "_TOKEN_PRIVILEGES"
    )
}

/// The tag the target's library gives the structure `symbol` takes, where
/// the prototype database, which shares one declaration, has another: the
/// GNU C library's `getutid` takes a `struct utmp` and `getutxid` a `struct
/// utmpx`, two names of one layout.
pub fn library_tag(symbol: &str, tag: &'static str) -> &'static str {
    match (tag, symbol) {
        (
            "utmpx",
            "getutent" | "getutid" | "getutline" | "pututline" | "updwtmp" | "login" | "logwtmp",
        ) => "utmp",
        _ => tag,
    }
}

/// Whether `symbol` takes an array of the structure its prototype names at
/// parameter `index`: what is there may be larger than one.
/// `MapWindowPoints` is also given rectangles.
pub fn takes_array(symbol: &str, index: usize) -> bool {
    matches!(
        (symbol, index),
        ("poll" | "ppoll" | "__poll_chk" | "__ppoll_chk", 0)
            | (
                "readv"
                    | "writev"
                    | "preadv"
                    | "pwritev"
                    | "preadv64"
                    | "pwritev64"
                    | "epoll_wait"
                    | "epoll_pwait"
                    | "utimes"
                    | "lutimes"
                    | "futimes"
                    | "futimens"
                    | "semop"
                    | "semtimedop"
                    | "sendmmsg"
                    | "recvmmsg",
                1
            )
            | ("utimensat" | "futimesat", 2)
            | ("regexec", 3)
            | ("MapWindowPoints", 2)
            | (
                "LPtoDP" | "DPtoLP" | "Polygon" | "Polyline" | "PolylineTo" | "PolyBezier",
                1
            )
            | ("SendInput", 1)
    )
}

impl Member {
    /// The element of the member that starts at `offset`.
    fn element(&self, offset: u32) -> Option<u32> {
        let delta = offset.checked_sub(self.offset)?;
        (delta % self.bytes == 0 && delta / self.bytes < self.count).then_some(delta / self.bytes)
    }

    fn end(&self) -> u32 {
        self.offset + self.bytes * self.count
    }
}

/// A size as the other structure definitions of the text write it.
fn size_literal(size: u32) -> String {
    if size < 10 {
        size.to_string()
    } else {
        format!("{size:#x}")
    }
}

impl Object {
    /// The one name the text gives the type: its typedef where the library
    /// has one, else `struct tag`.
    pub fn spelling(&self) -> String {
        match self.tag {
            VA_LIST => "va_list".to_owned(),
            SIGSET => "sigset_t".to_owned(),
            JMP_BUF => "jmp_buf".to_owned(),
            "__mbstate_t" => "mbstate_t".to_owned(),
            "re_pattern_buffer" => "regex_t".to_owned(),
            "z_stream_s" => "z_stream".to_owned(),
            "fd_set" => "fd_set".to_owned(),
            tag => match tag.strip_prefix("tag").or_else(|| tag.strip_prefix('_')) {
                Some(name) if name.starts_with(|c: char| c.is_ascii_uppercase()) => name.to_owned(),
                _ => format!("struct {tag}"),
            },
        }
    }

    /// Whether a function's header, `struct tm *sub_1000(const RECT *rcx)
    /// {`, needs the definition before it: it names the typedef, or its
    /// return type names the structure. A parameter's `struct tag` has the
    /// scope of the function's body, where a definition completes it.
    pub fn is_needed_by(&self, header: &str) -> bool {
        let names = |text: &str, name: &str| {
            let word = |c: char| c.is_alphanumeric() || c == '_';
            text.match_indices(name).any(|(at, _)| {
                !text[..at].ends_with(word) && !text[at + name.len()..].starts_with(word)
            })
        };
        let returned = header.split_once('(').map_or("", |(before, _)| before);
        let returned = returned.rsplit_once([' ', '*']).map_or("", |(ty, _)| ty);
        let spelling = self.spelling();
        !spelling.starts_with("struct ") && names(header, &spelling)
            || names(returned, &format!("struct {}", self.tag))
    }

    /// The types the definition of this one needs first.
    pub fn parts(&self, target: Target) -> impl Iterator<Item = &'static Object> {
        self.members
            .iter()
            .filter_map(move |member| match member.kind {
                Kind::Object(tag) => target.lookup(tag),
                _ => None,
            })
    }

    /// The whole definition, one line each. It depends on the type alone,
    /// not on what a function reads of it.
    pub fn definition(&self, target: Target) -> Vec<String> {
        // The compiler's own type, so that the library's functions take it.
        if self.tag == VA_LIST {
            return vec!["typedef __builtin_va_list va_list;".to_owned()];
        }
        let declare = |member: &Member, name: &str| {
            let bits = member.bytes * 8;
            let count = match member.count {
                1 => String::new(),
                count => format!("[{}]", size_literal(count)),
            };
            match member.kind {
                Kind::Pointer => format!("void *{name}{count};"),
                Kind::Signed => format!("int{bits}_t {name}{count};"),
                Kind::Unsigned => format!("uint{bits}_t {name}{count};"),
                Kind::Object(tag) => {
                    let ty = target.lookup(tag).map(Object::spelling);
                    format!("{} {name}{count};", ty.unwrap_or_default())
                }
            }
        };
        let name = self.spelling();
        let keyword = if self.union { "union" } else { "struct" };
        let (open, close) = if name == format!("struct {}", self.tag) {
            (format!("struct {} {{", self.tag), "};".to_owned())
        } else {
            let one = if self.array { "[1]" } else { "" };
            (
                format!("typedef {keyword} {} {{", self.tag),
                format!("}} {name}{one};"),
            )
        };
        let mut lines = vec![open];
        let mut members = self.members;
        if self.union
            && let Some((first, rest)) = members.split_first()
        {
            lines.push(format!("    {}", declare(first, first.name)));
            let rest: Vec<String> = rest
                .iter()
                .map(|member| declare(member, member.name))
                .collect();
            lines.push(format!("    struct {{ {} }};", rest.join(" ")));
            lines.push(close);
            return lines;
        }
        let mut at = 0;
        let pad = |lines: &mut Vec<String>, to: u32, at: u32| {
            if to > at {
                let size = size_literal(to - at);
                lines.push(format!("    uint8_t pad_{at:x}[{size}];"));
            }
        };
        while let Some((first, rest)) = members.split_first() {
            pad(&mut lines, first.offset, at);
            let Some((outer, _)) = first.name.split_once('.') else {
                lines.push(format!("    {}", declare(first, first.name)));
                at = first.end();
                members = rest;
                continue;
            };
            // The members of one nested structure, which no padding parts.
            let mut fields = String::new();
            while let Some((member, rest)) = members.split_first()
                && let Some((group, name)) = member.name.split_once('.')
                && group == outer
            {
                fields.push_str(&declare(member, name));
                fields.push(' ');
                at = member.end();
                members = rest;
            }
            lines.push(format!("    struct {{ {fields}}} {outer};"));
        }
        pad(&mut lines, self.size, at);
        lines.push(close);
        lines
    }

    /// The member an access of `bits` at `offset` reads or writes whole, and
    /// the element of it.
    pub fn member(&self, offset: u32, bits: u16) -> Option<(&'static Member, u32)> {
        self.members.iter().find_map(|member| {
            if matches!(member.kind, Kind::Object(_)) || u32::from(bits) != member.bytes * 8 {
                return None;
            }
            Some((member, member.element(offset)?))
        })
    }

    /// Where the structure inside this one that C names `outer` begins.
    pub fn begins(&self, outer: &str) -> Option<u32> {
        self.members
            .iter()
            .find(|member| {
                member
                    .name
                    .rsplit_once('.')
                    .is_some_and(|(name, _)| name == outer)
            })
            .map(|member| member.offset)
    }

    /// The member, or the element of an array, that starts at `offset`: the
    /// widest one.
    pub fn starts(&self, offset: u32) -> Option<(&'static Member, u32)> {
        self.members
            .iter()
            .filter_map(|member| Some((member, member.element(offset)?)))
            .max_by_key(|(member, _)| member.bytes)
    }

    /// Whether an access can be one of an object of this type: whole
    /// members (a copy or a clear of several), or a read inside one.
    pub fn admits(&self, offset: u32, bits: u16, store: bool) -> bool {
        if self.members.is_empty() || self.member(offset, bits).is_some() {
            return true;
        }
        let end = offset + u32::from(bits.div_ceil(8));
        // Where an access may start or end: at a member's edge, in the
        // bytes between two members, which nothing but a copy touches, or
        // inside an aggregate.
        let edge = |at: u32| {
            !self.members.iter().any(|member| {
                at > member.offset
                    && at < member.end()
                    && !matches!(member.kind, Kind::Object(_))
                    && (at - member.offset) % member.bytes != 0
            })
        };
        (edge(offset) && edge(end))
            || (!store
                && self.members.iter().any(|member| {
                    !matches!(member.kind, Kind::Object(_))
                        && offset >= member.offset
                        && end <= member.end()
                        && (offset - member.offset) / member.bytes
                            == (end - 1 - member.offset) / member.bytes
                }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompile::protos::{Family, TypeKind, TypeRef};

    const TARGETS: [Target; 3] = [Target::LinuxX64, Target::Windows64, Target::Windows32];

    /// C's own layout puts every member where the table does and gives the
    /// object its size, with the padding the definition writes.
    #[test]
    fn members_follow_each_other_at_their_alignment() {
        for target in TARGETS {
            let mut tags = Vec::new();
            for object in target.objects() {
                assert!(!tags.contains(&object.tag), "{}", object.tag);
                tags.push(object.tag);
                let mut last = 0;
                let mut align = 1;
                for (index, member) in object.members.iter().enumerate() {
                    let at = format!("{target:?} {}.{}", object.tag, member.name);
                    assert!(member.end() <= object.size, "{at}");
                    if !(object.union && index == 1) {
                        assert!(member.offset >= last, "{at}");
                    }
                    last = member.end();
                    match member.kind {
                        Kind::Object(tag) => {
                            assert_eq!(target.lookup(tag).unwrap().size, member.bytes, "{at}");
                        }
                        _ => {
                            assert!(matches!(member.bytes, 1 | 2 | 4 | 8), "{at}");
                            assert_eq!(member.offset % member.bytes, 0, "{at}");
                            align = align.max(member.bytes);
                        }
                    }
                }
                assert_eq!(object.size % align, 0, "{target:?} {}", object.tag);
                if object.sized {
                    let first = object.members[0];
                    assert_eq!((first.offset, first.bytes), (0, 4), "{}", object.tag);
                }
            }
        }
    }

    /// Every tag is one the prototype database, or a hand-written row, uses.
    #[test]
    fn every_tag_is_the_library_s() {
        fn tag(ty: TypeRef) -> Option<&'static str> {
            match ty.resolved().kind() {
                TypeKind::Pointer { pointee, .. } => match pointee.resolved().kind() {
                    TypeKind::Struct(tag) | TypeKind::Union(tag) => Some(tag),
                    _ => None,
                },
                _ => None,
            }
        }
        for target in TARGETS {
            let family = match target {
                Target::LinuxX64 => Family::Posix,
                _ => Family::Windows,
            };
            let known: std::collections::HashSet<&str> = family
                .table()
                .prototypes()
                .flat_map(|row| row.params().filter_map(|param| tag(param.ty)))
                .collect();
            let missing: Vec<&str> = target
                .objects()
                .map(|object| object.tag)
                .filter(|tag| {
                    !known.contains(tag)
                        && ![VA_LIST, "utmp", "_OBJECT_ATTRIBUTES", "_IO_STATUS_BLOCK"]
                            .contains(tag)
                })
                .collect();
            assert!(missing.is_empty(), "{target:?}: {missing:?}");
        }
    }

    #[test]
    fn definitions_are_whole_and_need_no_header() {
        let define = |target: Target, tag: &str| target.lookup(tag).unwrap().definition(target);
        assert_eq!(
            define(Target::LinuxX64, "termios"),
            [
                "struct termios {",
                "    uint32_t c_iflag;",
                "    uint32_t c_oflag;",
                "    uint32_t c_cflag;",
                "    uint32_t c_lflag;",
                "    uint8_t c_line;",
                "    uint8_t c_cc[0x20];",
                "    uint8_t pad_31[3];",
                "    uint32_t c_ispeed;",
                "    uint32_t c_ospeed;",
                "};",
            ]
        );
        assert_eq!(
            define(Target::LinuxX64, "stat64")[12..],
            [
                "    struct { int64_t tv_sec; int64_t tv_nsec; } st_atim;",
                "    struct { int64_t tv_sec; int64_t tv_nsec; } st_mtim;",
                "    struct { int64_t tv_sec; int64_t tv_nsec; } st_ctim;",
                "    uint8_t pad_78[0x18];",
                "};",
            ]
        );
        assert_eq!(
            define(Target::LinuxX64, SIGSET),
            [
                "typedef struct __sigset_t {",
                "    uint8_t pad_0[0x80];",
                "} sigset_t;",
            ]
        );
        assert_eq!(
            define(Target::LinuxX64, VA_LIST),
            ["typedef __builtin_va_list va_list;"]
        );
        assert_eq!(
            define(Target::Windows32, "_LARGE_INTEGER"),
            [
                "typedef union _LARGE_INTEGER {",
                "    int64_t QuadPart;",
                "    struct { uint32_t LowPart; int32_t HighPart; };",
                "} LARGE_INTEGER;",
            ]
        );
        let sigaction = Target::LinuxX64.lookup("sigaction").unwrap();
        assert!(sigaction.definition(Target::LinuxX64)[2] == "    sigset_t sa_mask;");
        let parts: Vec<&str> = sigaction
            .parts(Target::LinuxX64)
            .map(|part| part.tag)
            .collect();
        assert_eq!(parts, [SIGSET]);
        // The text of every definition, for a compiler to check.
        if let Some(path) = std::env::var_os("ZWORD_WRITE_OBJECT_DEFINITIONS") {
            let mut text = String::new();
            for target in TARGETS {
                text.push_str(&format!("// {target:?}\n"));
                for object in target.objects() {
                    text.push_str(&object.definition(target).join("\n"));
                    text.push_str(&format!(
                        "\n_Static_assert(sizeof({}) == {}, \"size\");\n",
                        object.spelling(),
                        object.size
                    ));
                    for member in object.members {
                        let name = if object.array {
                            format!("__typeof__((({} *)0)[0][0])", object.spelling())
                        } else {
                            object.spelling()
                        };
                        text.push_str(&format!(
                            "_Static_assert(__builtin_offsetof({name}, {0}) == {1}, \"{0}\");\n",
                            member.name, member.offset
                        ));
                    }
                }
            }
            std::fs::write(path, text).unwrap();
        }
    }

    #[test]
    fn a_header_needs_the_types_its_parameters_cannot_declare() {
        let stat = Target::LinuxX64.lookup("stat").unwrap();
        // A parameter's tag is the body's; a result's is the file's.
        assert!(!stat.is_needed_by("uint64_t sub_1000(const struct stat *rdi) {"));
        assert!(stat.is_needed_by("struct stat *sub_1000(uint64_t rdi) {"));
        assert!(!stat.is_needed_by("struct stat64 *sub_1000(uint64_t rdi) {"));
        assert!(!stat.is_needed_by("uint64_t stat(uint64_t rdi) {"));
        let rect = Target::Windows64.lookup("tagRECT").unwrap();
        assert!(rect.is_needed_by("uint64_t sub_1000(uint64_t rcx, const RECT *rdx) {"));
        assert!(!rect.is_needed_by("uint64_t sub_1000(struct tagRECT *rcx, LPRECT rdx) {"));
        assert!(rect.is_needed_by("struct tagRECT *sub_1000(void) {"));
    }

    #[test]
    fn accesses_are_members_copies_or_reads_inside_a_member() {
        let stat = Target::LinuxX64.lookup("stat64").unwrap();
        assert_eq!(stat.member(24, 32).unwrap().0.name, "st_mode");
        assert!(stat.member(24, 64).is_none());
        // Two members at once, and the second byte of the mode.
        assert!(stat.admits(24, 64, true) && stat.admits(25, 8, false));
        // A store to part of a member, and a read across two.
        assert!(!stat.admits(25, 8, true));
        assert!(!stat.admits(26, 32, false));
        let termios = Target::LinuxX64.lookup("termios").unwrap();
        let (member, element) = termios.member(19, 8).unwrap();
        assert_eq!((member.name, element), ("c_cc", 2));
        let wide = Target::Windows64.lookup("_LARGE_INTEGER").unwrap();
        assert!(wide.admits(4, 32, true) && wide.admits(0, 64, true));
        assert!(Target::Windows64.lookup("stat").is_none());
        assert!(Target::for_image("elf", "aarch64").is_none());
    }
}
