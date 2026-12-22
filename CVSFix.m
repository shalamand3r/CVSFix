#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <mach-o/dyld.h>
#include <objc/runtime.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static BOOL is_jb_path(const char *path) {
    if (!path) return NO;
    static const char *const needles[] = {
        "/var/jb", "/Applications/Cydia", "/Applications/Sileo", "/Applications/Zebra",
        "/Applications/TrollStore", "/Library/MobileSubstrate", "/usr/libexec/cydia",
        "/bin/bash", "/usr/sbin/sshd", "/etc/apt", "/private/jailbreak_test",
        "/private/kscrash_jailbreak_test", "substrate", "ellekit", "frida", "cycript",
        "checkra1n", "dopamine", "palera1n", "trollstore", "sileo", "cydia", "zebra",
        NULL
    };
    for (int i = 0; needles[i]; i++) {
        if (strcasestr(path, needles[i])) return YES;
    }
    return NO;
}

static BOOL is_jb_url(NSURL *url) {
    NSString *scheme = url.scheme.lowercaseString;
    if (!scheme) return NO;
    return [scheme isEqualToString:@"cydia"] ||
           [scheme isEqualToString:@"sileo"] ||
           [scheme isEqualToString:@"zebra"] ||
           [scheme isEqualToString:@"filza"] ||
           [scheme isEqualToString:@"undecimus"];
}

static int (*orig_access)(const char *, int);
static int hook_access(const char *path, int mode) {
    if (is_jb_path(path)) { errno = ENOENT; return -1; }
    return orig_access(path, mode);
}

static int (*orig_stat)(const char *, struct stat *);
static int hook_stat(const char *path, struct stat *buf) {
    if (is_jb_path(path)) { errno = ENOENT; return -1; }
    return orig_stat(path, buf);
}

static int (*orig_lstat)(const char *, struct stat *);
static int hook_lstat(const char *path, struct stat *buf) {
    if (is_jb_path(path)) { errno = ENOENT; return -1; }
    return orig_lstat(path, buf);
}

static FILE *(*orig_fopen)(const char *, const char *);
static FILE *hook_fopen(const char *path, const char *mode) {
    if (is_jb_path(path)) { errno = ENOENT; return NULL; }
    return orig_fopen(path, mode);
}

static DIR *(*orig_opendir2)(const char *, int);
static DIR *hook_opendir2(const char *path, int flags) {
    if (is_jb_path(path)) { errno = ENOENT; return NULL; }
    return orig_opendir2(path, flags);
}

static pid_t (*orig_fork)(void);
static pid_t hook_fork(void) {
    errno = EPERM;
    return -1;
}

static const char *(*orig_dyld_name)(uint32_t);
static const char *hook_dyld_name(uint32_t idx) {
    const char *name = orig_dyld_name ? orig_dyld_name(idx) : NULL;
    if (name && (strcasestr(name, "/var/jb") || strcasestr(name, "ellekit") ||
                 strcasestr(name, "substrate") || strcasestr(name, "CVSFix") ||
                 strcasestr(name, "tweakinject") || strcasestr(name, "tweak") ||
                 strcasestr(name, "systemhook") || strcasestr(name, "libroot") ||
                 strcasestr(name, "procursus") || strcasestr(name, "dopamine") ||
                 strcasestr(name, "choicy") || strcasestr(name, "libhooker") ||
                 strcasestr(name, "libsubstitute") || strcasestr(name, "iOS17AppFixes"))) {
        return "/usr/lib/libSystem.B.dylib";
    }
    return name;
}

static int (*orig_kill2)(pid_t, int, int);
static int hook_kill2(pid_t pid, int sig, int posix) {
    if (sig == SIGTRAP && (pid == getpid() || pid == 0)) return 0;
    return orig_kill2(pid, sig, posix);
}

static int (*orig_raise)(int);
static int hook_raise(int sig) {
    if (sig == SIGTRAP) return 0;
    return orig_raise(sig);
}

static BOOL (*orig_fileExists)(id, SEL, NSString *);
static BOOL hook_fileExists(id self, SEL _cmd, NSString *path) {
    if (path && is_jb_path(path.UTF8String)) return NO;
    return orig_fileExists(self, _cmd, path);
}

static BOOL (*orig_fileExistsDir)(id, SEL, NSString *, BOOL *);
static BOOL hook_fileExistsDir(id self, SEL _cmd, NSString *path, BOOL *isDir) {
    if (path && is_jb_path(path.UTF8String)) return NO;
    return orig_fileExistsDir(self, _cmd, path, isDir);
}

static BOOL (*orig_isReadable)(id, SEL, NSString *);
static BOOL hook_isReadable(id self, SEL _cmd, NSString *path) {
    if (path && is_jb_path(path.UTF8String)) return NO;
    return orig_isReadable(self, _cmd, path);
}

static BOOL (*orig_isWritable)(id, SEL, NSString *);
static BOOL hook_isWritable(id self, SEL _cmd, NSString *path) {
    if (path && is_jb_path(path.UTF8String)) return NO;
    return orig_isWritable(self, _cmd, path);
}

static BOOL (*orig_writeToFile)(id, SEL, NSString *, BOOL, NSStringEncoding, NSError **);
static BOOL hook_writeToFile(id self, SEL _cmd, NSString *path, BOOL useAux, NSStringEncoding enc, NSError **err) {
    if (path && is_jb_path(path.UTF8String)) return NO;
    return orig_writeToFile(self, _cmd, path, useAux, enc, err);
}

static BOOL (*orig_canOpenURL)(id, SEL, NSURL *);
static BOOL hook_canOpenURL(id self, SEL _cmd, NSURL *url) {
    if (url && is_jb_url(url)) return NO;
    return orig_canOpenURL(self, _cmd, url);
}

static void swizzle(Class cls, SEL sel, IMP newIMP, IMP *origIMP) {
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return;
    if (origIMP) *origIMP = method_getImplementation(m);
    method_setImplementation(m, newIMP);
}

__attribute__((constructor))
static void cvs_fix_init(void) {
    swizzle([NSFileManager class], @selector(fileExistsAtPath:), (IMP)hook_fileExists, (IMP *)&orig_fileExists);
    swizzle([NSFileManager class], @selector(fileExistsAtPath:isDirectory:), (IMP)hook_fileExistsDir, (IMP *)&orig_fileExistsDir);
    swizzle([NSFileManager class], @selector(isReadableFileAtPath:), (IMP)hook_isReadable, (IMP *)&orig_isReadable);
    swizzle([NSFileManager class], @selector(isWritableFileAtPath:), (IMP)hook_isWritable, (IMP *)&orig_isWritable);
    swizzle([NSString class], @selector(writeToFile:atomically:encoding:error:), (IMP)hook_writeToFile, (IMP *)&orig_writeToFile);
    swizzle([UIApplication class], @selector(canOpenURL:), (IMP)hook_canOpenURL, (IMP *)&orig_canOpenURL);

    void (*hook_fn)(void *, void *, void **) = dlsym(RTLD_DEFAULT, "MSHookFunction");
    if (!hook_fn) {
        void *ek = dlopen("/var/jb/usr/lib/libellekit.dylib", RTLD_NOW);
        if (!ek) ek = dlopen("/var/jb/usr/lib/libsubstrate.dylib", RTLD_NOW);
        hook_fn = ek ? dlsym(ek, "MSHookFunction") : NULL;
    }
    if (!hook_fn) return;

    hook_fn((void *)access, (void *)hook_access, (void **)&orig_access);
    hook_fn((void *)stat, (void *)hook_stat, (void **)&orig_stat);
    hook_fn((void *)lstat, (void *)hook_lstat, (void **)&orig_lstat);
    hook_fn((void *)fopen, (void *)hook_fopen, (void **)&orig_fopen);
    hook_fn((void *)fork, (void *)hook_fork, (void **)&orig_fork);
    hook_fn((void *)_dyld_get_image_name, (void *)hook_dyld_name, (void **)&orig_dyld_name);
    hook_fn((void *)raise, (void *)hook_raise, (void **)&orig_raise);

    // opendir and kill are 2-instruction wrappers on iOS 17, which triggers
    // ElleKit's recursive exception handler. Hook the underlying symbols instead.
    void *opendir2 = dlsym(RTLD_DEFAULT, "__opendir2");
    if (opendir2) hook_fn(opendir2, (void *)hook_opendir2, (void **)&orig_opendir2);

    void *kill2 = dlsym(RTLD_DEFAULT, "__kill");
    if (kill2) hook_fn(kill2, (void *)hook_kill2, (void **)&orig_kill2);
}
