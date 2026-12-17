#import <Foundation/Foundation.h>
#include <stdarg.h>
#include <stdio.h>

#include <libjailbreak/libjailbreak.h>
#include "common.h"


#define APP_PATH_PREFIX "/private/var/containers/Bundle/Application/"
#define NULL_UUID "00000000-0000-0000-0000-000000000000"

NSString *getAppBundlePathFromSpawnPath(const char *path)
{
    if (!path) return nil;

    char abspath[PATH_MAX];
    if (!realpath(path, abspath)) return nil;

    if (strncmp(abspath, APP_PATH_PREFIX, sizeof(APP_PATH_PREFIX) - 1) != 0)
        return nil;

    char *p1 = abspath + sizeof(APP_PATH_PREFIX) - 1;
    char *p2 = strchr(p1, '/');
    if (!p2) return nil;

    //is normal app or jailbroken app/daemon?
    if ((p2 - p1) != (sizeof(NULL_UUID) - 1))
        return nil;

    char *p = strstr(p2, ".app/");
    if (!p) return nil;

    p[sizeof(".app/") - 1] = '\0';

    return [NSString stringWithUTF8String:abspath];
}

// get main bundle identifier of app for (PlugIns's) executable path
NSString *getAppIdentifierFromPath(const char *path)
{
    if (!path) return nil;

    NSString *bundlePath = getAppBundlePathFromSpawnPath(path);
    if (!bundlePath) return nil;

    NSDictionary *appInfo = [NSDictionary dictionaryWithContentsOfFile:[NSString stringWithFormat:@"%@/Info.plist", bundlePath]];
    if (!appInfo) return nil;

    NSString *identifier = appInfo[@"CFBundleIdentifier"];
    if (!identifier) return nil;

    return identifier;
}

NSSet* builtinApps()
{
    static NSSet* apps = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        JBLogDebug("Initializing builtin apps set");
        apps = [NSSet setWithObjects:@"com.opa334.Dopamine-roothide", nil];
        NSString* customBundleId = [NSString stringWithContentsOfFile:JBROOT_PATH(@"/basebin/.AppIdentifier") encoding:NSUTF8StringEncoding error:nil];
        if(customBundleId && customBundleId.length > 0) {
            JBLogDebug("Added custom bundle identifier to builtin apps: %s", customBundleId.UTF8String);
            apps = [apps setByAddingObject:customBundleId];
        }
    });
    return apps;
}

static NSDictionary* readRootHideConfig(void)
{
    NSString* configFilePath = JBROOT_PATH(@"/var/mobile/Library/RootHide/RootHideConfig.plist");
    return [NSDictionary dictionaryWithContentsOfFile:configFilePath];
}

static id rootHideConfigValue(NSDictionary* config, NSString* key)
{
    id value = config[key];
    if(value) return value;
    id settings = config[@"settings"];
    if([settings isKindOfClass:[NSDictionary class]]) {
        return settings[key];
    }
    return nil;
}

static BOOL rootHideConfigFlag(NSDictionary* config, NSString* key)
{
    id value = rootHideConfigValue(config, key);
    if([value isKindOfClass:[NSNumber class]]) return [value boolValue];
    return NO;
}

static BOOL rootHideWhitelistMode(NSDictionary* config)
{
    return rootHideConfigFlag(config, @"whitelistMode");
}

void roothidePrivilegedDebugLog(const char *fmt, ...)
{
    if(!fmt) return;
    char message[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(message, sizeof(message), fmt, ap);
    va_end(ap);
    const char *logPath = JBROOT_PATH("/var/mobile/Library/Preferences/com.honanq.libhooker.privileged.log");
    FILE *fp = logPath ? fopen(logPath, "a") : NULL;
    if(fp) {
        fprintf(fp, "[%d] %s\n", getpid(), message);
        fclose(fp);
    }
}

bool isBlacklistedApp(const char* identifier)
{
    if(!identifier) return false;

    if([builtinApps() containsObject:@(identifier)]) return false;

    NSDictionary* config = readRootHideConfig();
    if(!config) return false;

    BOOL selected = NO;
    NSDictionary* appconfig = config[@"appconfig"];
    if([appconfig isKindOfClass:[NSDictionary class]]) {
        id value = appconfig[@(identifier)];
        if([value isKindOfClass:[NSNumber class]]) selected = [value boolValue];
    }

    if(rootHideWhitelistMode(config)) {
        // 白名单模式：只有被选中的应用才注入插件，未选中的应用视为受限。
        // RootHide 管理器不列出 Apple 系统应用，保持它们原有行为。
        if([@(identifier) hasPrefix:@"com.apple."]) return false;
        return !selected;
    }

    return selected;
}

// 特权模式：应用仍保持 RootHide 黑名单状态，但管理器规则把该应用设为“特权”并勾选了插件时，
// launchdhook 的黑名单分支会额外注入最小 libhooker 加载器，由加载器只加载勾选的插件。
bool roothidePrivilegedInjectionAllowed(const char* path)
{
    if(!path) return false;

    NSString* identifier = getAppIdentifierFromPath(path);
    if(!identifier) {
        roothidePrivilegedDebugLog("priv path=%s identifier=nil", path);
        return false;
    }

    NSDictionary* policy = [NSDictionary dictionaryWithContentsOfFile:JBROOT_PATH(@"/var/mobile/Library/Preferences/com.honanq.libhooker.manager.plist")];
    if(![policy isKindOfClass:[NSDictionary class]]) {
        roothidePrivilegedDebugLog("priv id=%s policy=nil", identifier.UTF8String);
        return false;
    }

    id enabled = policy[@"Enabled"];
    if([enabled isKindOfClass:[NSNumber class]] && ![enabled boolValue]) {
        roothidePrivilegedDebugLog("priv id=%s enabled=NO", identifier.UTF8String);
        return false;
    }

    NSDictionary* apps = policy[@"Apps"];
    if(![apps isKindOfClass:[NSDictionary class]]) {
        roothidePrivilegedDebugLog("priv id=%s apps=nil keys=%s", identifier.UTF8String, [[policy allKeys] description].UTF8String);
        return false;
    }

    id choice = apps[identifier];
    if(![choice isKindOfClass:[NSDictionary class]]) {
        roothidePrivilegedDebugLog("priv id=%s choice=nil apps=%lu", identifier.UTF8String, (unsigned long)apps.count);
        return false;
    }

    id privileged = choice[@"Privileged"];
    if(![privileged isKindOfClass:[NSDictionary class]]) {
        roothidePrivilegedDebugLog("priv id=%s choiceKeys=%s", identifier.UTF8String, [(NSDictionary *)choice description].UTF8String);
        return false;
    }

    for(id file in privileged) {
        if([file isKindOfClass:[NSString class]] && [privileged[file] boolValue]) {
            roothidePrivilegedDebugLog("priv id=%s result=YES files=%lu", identifier.UTF8String, (unsigned long)[(NSDictionary *)privileged count]);
            return true;
        }
    }

    roothidePrivilegedDebugLog("priv id=%s result=NO privileged=%s", identifier.UTF8String, [(NSDictionary *)privileged description].UTF8String);
    return false;
}

bool isBlacklistedPath(const char* path)
{
    if(!path) return false;
    NSString* identifier = getAppIdentifierFromPath(path);
    if(!identifier) return false;
    return isBlacklistedApp(identifier.UTF8String);
}
