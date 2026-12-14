#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include "h5frida_bridge.h"
#include <dlfcn.h>
#include <string>

static std::string g_err;
static id g_frida = nil; // h5frida instance

static void set_err(NSString *s) {
  g_err = s ? s.UTF8String : "";
}
const char *h5f_last_error(void) { return g_err.c_str(); }

// ObjC: -[h5frida Active:Code:Patch:] など（H5GG JS の ActiveCodePatch）
static BOOL call3(id obj, const char *selName, NSString *a, NSNumber *b, NSString *c) {
  if (!obj) return NO;
  SEL sel = sel_registerName(selName);
  if (![obj respondsToSelector:sel]) return NO;
  NSMethodSignature *sig = [obj methodSignatureForSelector:sel];
  if (!sig || sig.numberOfArguments < 5) return NO; // self,_cmd,a,b,c
  NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
  inv.selector = sel;
  inv.target = obj;
  [inv setArgument:&a atIndex:2];
  [inv setArgument:&b atIndex:3];
  [inv setArgument:&c atIndex:4];
  [inv invoke];
  const char *retType = sig.methodReturnType;
  if (retType && (retType[0] == 'c' || retType[0] == 'B' || retType[0] == 'C')) {
    BOOL r = NO;
    [inv getReturnValue:&r];
    return r;
  }
  // id return — treat non-nil as ok
  if (retType && retType[0] == '@') {
    __unsafe_unretained id r = nil;
    [inv getReturnValue:&r];
    return r != nil;
  }
  return YES;
}

static id create_frida_instance(void) {
  Class cls = NSClassFromString(@"h5frida");
  if (!cls) {
    // dylib を明示ロード
    NSString *dir = [[NSBundle mainBundle].executablePath stringByDeletingLastPathComponent];
    NSArray *paths = @[
      [dir stringByAppendingPathComponent:@"h5frida.dylib"],
      @"h5frida.dylib",
    ];
    for (NSString *p in paths) {
      dlopen(p.fileSystemRepresentation, RTLD_NOW | RTLD_GLOBAL);
    }
    cls = NSClassFromString(@"h5frida");
  }
  if (!cls) return nil;
  id obj = [[cls alloc] init];
  return obj;
}

bool h5f_init(void) {
  if (g_frida) return true;
  g_frida = create_frida_instance();
  if (!g_frida) {
    set_err(@"h5frida class/instance not found (is h5frida.dylib loaded?)");
    return false;
  }
  // セレクタ確認
  if (![g_frida respondsToSelector:sel_registerName("Active:Code:Patch:")] &&
      ![g_frida respondsToSelector:sel_registerName("Apply:Code:Patch:")]) {
    set_err(@"h5frida instance missing Active/Apply CodePatch selectors");
    g_frida = nil;
    return false;
  }
  set_err(@"h5frida ready");
  return true;
}

bool h5f_active(const char *module, uint64_t offset, const char *hex) {
  if (!h5f_init()) return false;
  NSString *m = [NSString stringWithUTF8String:module ? module : "YWP"];
  NSNumber *o = @(offset);
  NSString *h = [NSString stringWithUTF8String:hex ? hex : ""];

  if (call3(g_frida, "Active:Code:Patch:", m, o, h)) {
    set_err(@"Active:Code:Patch: ok");
    return true;
  }
  if (call3(g_frida, "Apply:Code:Patch:", m, o, h)) {
    set_err(@"Apply:Code:Patch: ok");
    return true;
  }
  set_err(@"Active/Apply returned false or selector mismatch");
  return false;
}

bool h5f_deactive(const char *module, uint64_t offset, const char *hex) {
  if (!h5f_init()) return false;
  NSString *m = [NSString stringWithUTF8String:module ? module : "YWP"];
  NSNumber *o = @(offset);
  NSString *h = [NSString stringWithUTF8String:hex ? hex : ""];
  if (call3(g_frida, "Deactive:Code:Patch:", m, o, h)) {
    set_err(@"Deactive ok");
    return true;
  }
  set_err(@"Deactive failed");
  return false;
}
