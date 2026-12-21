#!/usr/bin/env python3
"""Run the production reflection bridge with fake Binder services, not Android acceptance."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
STUBS = {
    "android/content/Context.java": """package android.content;
public class Context {
 public android.content.pm.PackageManager getPackageManager() {
  return new android.content.pm.PackageManager();
 }
}
""",
    "android/content/pm/PackageItemInfo.java": """package android.content.pm;
public class PackageItemInfo {
 public String packageName;
 public CharSequence loadLabel(PackageManager pm) {
  if (packageName.endsWith(".old")) throw new IllegalStateException();
  return "Mail";
 }
}
""",
    "android/content/pm/ApplicationInfo.java": """package android.content.pm;
public class ApplicationInfo extends PackageItemInfo {
 public static final int FLAG_SYSTEM=1, FLAG_UPDATED_SYSTEM_APP=128;
 public int flags;
 ApplicationInfo(String name, int flags) { this.packageName=name; this.flags=flags; }
}
""",
    "android/content/pm/PackageManager.java": """package android.content.pm;
public class PackageManager {
 public java.util.List<ApplicationInfo> getInstalledApplications(int flags) {
  if (flags != 0) throw new AssertionError();
  return java.util.Arrays.asList(
    new ApplicationInfo("com.android.thirdparty", 4),
    new ApplicationInfo("example.system", 1),
    new ApplicationInfo("example.old", 128),
    new ApplicationInfo("example.both", 129),
    new ApplicationInfo("invalid name", 0));
 }
}
""",
    "android/os/Looper.java": """package android.os;
public class Looper {
 public static Looper current;
 public static Looper myLooper() { return current; }
 public static void prepare() { current=new Looper(); }
 public static void prepareMainLooper() { prepare(); }
}
""",
    "android/app/ActivityThread.java": """package android.app;
public class ActivityThread {
 public static ActivityThread current;
 public static ActivityThread currentActivityThread() { return current; }
 public static ActivityThread systemMain() {
  if (android.os.Looper.myLooper()==null) throw new AssertionError("missing looper");
  current=new ActivityThread(); return current;
 }
 public android.content.Context getSystemContext() { return new android.content.Context(); }
}
""",
    "android/net/HwNetworkPolicyManager.java": """package android.net;
import java.util.*;
public class HwNetworkPolicyManager {
 public static int POLICY_HW_RESTRICT_MOBILE=1, POLICY_HW_RESTRICT_WIFI=2,
                   POLICY_HW_RESTRICT_ROAMING_MOBILE=4;
 // Deliberately differs from the historical firmware number: production must
 // read the named constant on the running device instead of embedding it.
 public static int TRANSCODE_GET_HWUIDPOLICY=731;
 public static Map<Integer,Integer> values=new TreeMap<>();
 public static Set<Integer> queried=new TreeSet<>();
 public static int writes, wrapperReads;
 public static boolean unavailable, failRead, failWrite, ignore, failAfterWrite;
 public static boolean binderUnavailable, falseTransaction, emptyReply, extraReply;
 public static boolean falseAfterWrite, emptyAfterWrite, extraAfterWrite;
 public android.os.IBinder mNetworkPolicyManagerService = binderUnavailable ? null
     : new android.os.IBinder() {
  public boolean transact(int code, android.os.Parcel data, android.os.Parcel reply, int flags) {
   if (code!=TRANSCODE_GET_HWUIDPOLICY || flags!=0) throw new AssertionError("guessed transaction");
   if (failRead) throw new IllegalStateException("private_huawei_error");
   data.setDataPosition(0);
   int uid=data.readInt(); queried.add(uid);
   if (falseTransaction) return false;
   if (emptyReply) return true;
   reply.writeInt(values.getOrDefault(uid,0));
   if (extraReply) reply.writeInt(0);
   reply.setDataPosition(0);
   return true;
  }
 };
 public static HwNetworkPolicyManager from(android.content.Context context) {
  return unavailable ? null : new HwNetworkPolicyManager();
 }
 public int getHwUidPolicy(int uid) {
  wrapperReads++;
  if (failRead) throw new IllegalStateException("private_huawei_error");
  queried.add(uid); return values.getOrDefault(uid,0);
 }
 public void setHwUidPolicy(int uid,int policy) {
  if (failWrite) throw new SecurityException("private_huawei_error");
  writes++; if (!ignore) values.put(uid,policy);
  if (falseAfterWrite) falseTransaction=true;
  if (emptyAfterWrite) emptyReply=true;
  if (extraAfterWrite) extraReply=true;
  if (failAfterWrite) failRead=true;
 }
}
""",
    "android/system/Os.java": """package android.system;
public class Os {
 public static boolean fail;
 public static int calls;
 public static void setgid(int gid) {
  calls++;
  if (fail) throw new SecurityException("private_identity_failure");
  if (gid != 1000) throw new AssertionError();
 }
 public static void setuid(int uid) { calls++; android.os.Process.uid=uid; }
}
""",
    "android/os/Process.java": """package android.os;
public class Process {
 public static int uid;
 public static int myUid() { return uid; }
}
""",
    "android/os/IBinder.java": """package android.os;
public interface IBinder {
 default boolean transact(int code, Parcel data, Parcel reply, int flags) throws RemoteException {
  return false;
 }
}
""",
    "android/os/Parcel.java": """package android.os;
import java.util.*;
public class Parcel {
 private final List<Integer> values=new ArrayList<>();
 private int position;
 private boolean disposed;
 public static int obtained, recycled;
 public static Parcel obtain() { obtained++; return new Parcel(); }
 public void writeInt(int value) { values.add(value); position+=4; }
 public int readInt() {
  // Model the unsafe empty-reply behavior that the OEM wrapper cannot detect.
  if (position>=dataSize()) return 0;
  int value=values.get(position/4); position+=4; return value;
 }
 public int dataSize() { return values.size()*4; }
 public int dataPosition() { return position; }
 public void setDataPosition(int value) { position=value; }
 public void recycle() {
  if (disposed) throw new AssertionError("Parcel recycled twice");
  disposed=true; recycled++;
 }
}
""",
    "android/os/RemoteException.java": """package android.os;
public class RemoteException extends Exception {
 public RemoteException(String message) { super(message); }
}
""",
    "android/os/ServiceManager.java": """package android.os;
public class ServiceManager {
 public static boolean unavailable;
 public static IBinder getService(String name) { return unavailable ? null : new IBinder() {}; }
} """,
    "android/content/pm/IPackageManager.java": """package android.content.pm;
public interface IPackageManager { String[] getPackagesForUid(int uid); }
""",
    "android/app/AppGlobals.java": """package android.app;
import android.content.pm.IPackageManager;
public class AppGlobals {
 public static String[] names = {"app.one", "app.shared"};
 public static int calls, changeAt;
 public static IPackageManager getPackageManager() {
  return new IPackageManager() { public String[] getPackagesForUid(int uid) {
   calls++; return changeAt>0 && calls>=changeAt ? new String[]{"app.replaced"} : names;
  } };
 }
} """,
    "android/net/OplusNetworkingControlManager.java": """package android.net;
import java.util.*;
public class OplusNetworkingControlManager {
 public static Object response = new TreeMap<Integer,Integer>();
 public static int writes;
 public static boolean ignore, unavailable;
 public static OplusNetworkingControlManager getOplusNetworkingControlManager() {
  if (android.system.Os.calls > 0 && android.os.Process.myUid() != 1000)
   throw new AssertionError("Binder opened before identity drop");
  return unavailable ? null : new OplusNetworkingControlManager();
 }
 public Object getPolicyList() { return response; }
 @SuppressWarnings("unchecked")
 public void setUidPolicy(int uid, int policy) {
  if (android.os.Process.myUid() != 1000 || android.system.Os.calls != 2)
   throw new SecurityException("Only available to whilte list package, your package:null");
  writes++;
  if (!ignore) ((Map<Integer,Integer>)response).put(uid, policy);
 }
} """,
    "android/net/INetworkPolicyManager.java": """package android.net;
import java.util.*;
import android.os.IBinder;
public interface INetworkPolicyManager {
 int getUidPolicy(int uid);
 int[] getUidsWithPolicy(int policy);
 void setUidPolicy(int uid, int policy);
 boolean getFirewallRuleWifi(int uid) throws android.os.RemoteException;
 boolean getFirewallRuleMobileData(int uid) throws android.os.RemoteException;
 void setFirewallRuleWifi(int uid,boolean allow);
 void setFirewallRuleMobileData(int uid,boolean allow);
 class Stub {
  public static Map<Integer,Integer> values = new TreeMap<>();
  public static Map<Integer,Boolean> wifi = new TreeMap<>(), mobile = new TreeMap<>();
  public static Set<Integer> queried = new TreeSet<>();
  public static int firewallWrites;
  public static boolean firewallReadFailure, firewallWriteFailure, firewallIgnore, failAfterWrite;
  public static int writes;
  public static boolean clearRejectAfterListing;
  public static INetworkPolicyManager asInterface(IBinder binder) {
   return new INetworkPolicyManager() {
    public int getUidPolicy(int uid) { Integer value=values.get(uid); return value==null?0:value; }
    public int[] getUidsWithPolicy(int policy) {
     int[] result = values.keySet().stream().filter(k -> (values.get(k)&policy)!=0)
        .mapToInt(Integer::intValue).toArray();
     if (clearRejectAfterListing) values.put(12001, values.get(12001)&~1);
     return result;
    }
    public void setUidPolicy(int uid, int policy) { writes++; values.put(uid,policy); }
    public boolean getFirewallRuleWifi(int uid) throws android.os.RemoteException {
     if (firewallReadFailure) throw new android.os.RemoteException("private_samsung_read_error");
     queried.add(uid); return wifi.getOrDefault(uid,true);
    }
    public boolean getFirewallRuleMobileData(int uid) throws android.os.RemoteException {
     if (firewallReadFailure) throw new android.os.RemoteException("private_samsung_read_error");
     queried.add(uid); return mobile.getOrDefault(uid,true);
    }
    public void setFirewallRuleWifi(int uid,boolean allow) {
     if (firewallWriteFailure) throw new SecurityException("private_samsung_write_error");
     firewallWrites++; if (!firewallIgnore) wifi.put(uid,allow);
     if (failAfterWrite) firewallReadFailure=true;
    }
    public void setFirewallRuleMobileData(int uid,boolean allow) {
     if (firewallWriteFailure) throw new SecurityException("private_samsung_write_error");
     firewallWrites++; if (!firewallIgnore) mobile.put(uid,allow);
     if (failAfterWrite) firewallReadFailure=true;
    }
   };
  }
 }
} """,
}
HARNESS = r'''package io.github.magicnet;
import java.io.*;
import java.util.*;
import android.net.OplusNetworkingControlManager;
import android.net.INetworkPolicyManager;
import android.net.HwNetworkPolicyManager;
public class BridgeTest {
 static String run(String... args) throws Exception {
  ByteArrayOutputStream buffer = new ByteArrayOutputStream();
  PrintStream previous = System.out;
  int originalUid = android.os.Process.uid;
  android.system.Os.calls=0;
  try { System.setOut(new PrintStream(buffer, true, "UTF-8")); NetworkPolicyBridge.main(args); }
  finally { System.setOut(previous); android.os.Process.uid=originalUid; }
  return buffer.toString("UTF-8");
 }
 static void check(boolean ok, String reason) { if (!ok) throw new AssertionError(reason); }
 static void seed(String provider, int uid, int value) {
  if (provider.equals("huawei")) HwNetworkPolicyManager.values.put(uid,value);
  else if (provider.equals("samsung_wifi")) INetworkPolicyManager.Stub.wifi.put(uid,value==0);
  else INetworkPolicyManager.Stub.mobile.put(uid,value==0);
 }
 static int value(String provider, int uid) {
  if (provider.equals("huawei")) return HwNetworkPolicyManager.values.getOrDefault(uid,0);
  return (provider.equals("samsung_wifi") ? INetworkPolicyManager.Stub.wifi
      : INetworkPolicyManager.Stub.mobile).getOrDefault(uid,true) ? 0 : 1;
 }
 static int writes(String provider) {
  return provider.equals("huawei") ? HwNetworkPolicyManager.writes
      : INetworkPolicyManager.Stub.firewallWrites;
 }
 static Set<Integer> queried(String provider) {
  return provider.equals("huawei") ? HwNetworkPolicyManager.queried
      : INetworkPolicyManager.Stub.queried;
 }
 static String change(String provider, int before, int after) throws Exception {
  return run("change",provider,"12001",Integer.toString(before),Integer.toString(after),
      "app.one,app.shared");
 }
 public static void main(String[] args) throws Exception {
  Map<Integer,Integer> map=new TreeMap<>(); map.put(12001,4); map.put(13002,2);
  OplusNetworkingControlManager.response=map;
  String provider=args.length>1 ? args[1] : "huawei";
  int deny=provider.equals("huawei") ? 7 : 1;
  String result;
  switch (args[0]) {
   case "readonly":
    result=run("inspect","oplus");
    check(result.contains("\"uid\":12001") && result.contains("\"uid\":13002"), result);
    check(run("allow","oplus","12001","4").contains("invalid_request"), "legacy write accepted");
    check(OplusNetworkingControlManager.writes==0, "inspection wrote policies"); break;
   case "malformed":
    OplusNetworkingControlManager.response=Collections.singletonMap("private_uid", "private_error");
    result=run("inspect","oplus");
    check(!result.contains("private_"), "private framework text leaked"); break;
   case "unavailable":
    OplusNetworkingControlManager.unavailable=true; result=run("inspect","oplus"); break;
   case "repair_rollback":
    result=run("change","oplus","12001","4","0","app.one,app.shared");
    check(result.contains("\"configured_verified\":true") && map.get(12001)==0,result);
    result=run("change","oplus","12001","0","4","app.one,app.shared");
    check(map.get(12001)==4 && map.get(13002)==2,"rollback or unrelated policy changed");
    check(OplusNetworkingControlManager.writes==2,"wrong write count"); break;
   case "conflict":
    result=run("change","oplus","12001","2","0","app.one,app.shared");
    check(OplusNetworkingControlManager.writes==0,"stale observation changed policy"); break;
   case "shared_identity":
    result=run("change","oplus","12001","4","0","app.one");
    check(OplusNetworkingControlManager.writes==0,"unreviewed shared identity changed"); break;
   case "unprivileged":
    android.os.Process.uid=2000;
    result=run("change","oplus","12001","4","0","app.one,app.shared");
    check(OplusNetworkingControlManager.writes==0,"unprivileged write"); break;
   case "system_caller":
    android.os.Process.uid=1000;
    result=run("change","oplus","12001","4","0","app.one,app.shared");
    check(android.system.Os.calls==0 && OplusNetworkingControlManager.writes==0,
      "system caller bypassed root authorization"); break;
   case "identity_drop_failure":
    android.system.Os.fail=true;
    result=run("change","oplus","12001","4","0","app.one,app.shared");
    check(OplusNetworkingControlManager.writes==0 && !result.contains("private_"),
      "failed identity drop wrote or leaked details"); break;
   case "readback":
    OplusNetworkingControlManager.ignore=true;
    result=run("change","oplus","12001","4","0","app.one,app.shared");
    check(OplusNetworkingControlManager.writes==1,"unbounded repair loop"); break;
   case "unknown":
    for (String[] pair : new String[][] {{"3","0"},{"8","0"},{"-1","0"},{"0","-1"}}) {
     check(run("change","oplus","12001",pair[0],pair[1],"app.one,app.shared")
        .contains("repair_unsupported"),"unknown policy accepted");
    }
    check(OplusNetworkingControlManager.writes==0,"unknown policy written");
    result="{\"ok\":true}"; break;
   case "identity_classes":
    for (String uid : new String[] {"1000","20000","90000","99001","-1"}) {
     check(run("change","oplus",uid,"4","0","app.one,app.shared")
       .contains("repair_unsupported"),"non-application identity accepted");
    }
    map.put(112001,4);
    result=run("change","oplus","112001","4","0","app.one,app.shared");
    check(map.get(112001)==0 && map.get(12001)==4,"Android user scope lost"); break;
   case "android":
    INetworkPolicyManager.Stub.values.put(12001,5);
    INetworkPolicyManager.Stub.values.put(13002,1);
    result=run("change","android","12001","5","4","app.one,app.shared");
    check(result.contains("\"configured_verified\":true"),result);
    check(INetworkPolicyManager.Stub.values.get(12001)==4,"unrelated allow bit lost");
    check(INetworkPolicyManager.Stub.values.get(13002)==1,"other app altered");
    result=run("get","android","12001");
    check(result.contains("\"policy\":4"),"non-reject policy absent from exact query"); break;
   case "android_list_race":
    INetworkPolicyManager.Stub.values.put(12001,5);
    INetworkPolicyManager.Stub.values.put(13002,9);
    INetworkPolicyManager.Stub.values.put(14003,1);
    INetworkPolicyManager.Stub.clearRejectAfterListing=true;
    result=run("inspect","android");
    check(INetworkPolicyManager.Stub.values.get(12001)==4,"race did not clear reject bit");
    check(INetworkPolicyManager.Stub.writes==0,"inspection changed policies"); break;
   case "oem_inspect":
    seed(provider,12001,deny); seed(provider,13002,deny); seed(provider,112001,deny);
    seed(provider,14003,0);
    result=run("inspect",provider,"112001,14003,12001");
    check(queried(provider).equals(new TreeSet<>(Arrays.asList(12001,14003,112001))),
      "inspection escaped selected Android user identities");
    check(writes(provider)==0,"inspection wrote policy"); break;
   case "oem_empty":
    seed(provider,12001,deny);
    result=run("inspect",provider,"");
    check(queried(provider).isEmpty() && writes(provider)==0,"empty selection touched policy"); break;
   case "oem_repair_rollback":
    seed(provider,13002,deny);
    INetworkPolicyManager.Stub.wifi.put(12001,false);
    INetworkPolicyManager.Stub.mobile.put(12001,false);
    int limit=provider.equals("huawei") ? 7 : 1;
    for (int policy=1;policy<=limit;policy++) {
     seed(provider,12001,policy);
     result=change(provider,policy,0);
     check(result.contains("\"configured_verified\":true") && value(provider,12001)==0,result);
     check(run("get",provider,"12001").contains("\"policy\":0"),"allowed state misread");
     if (!provider.equals("huawei")) {
      String other=provider.equals("samsung_wifi") ? "samsung_mobile" : "samsung_wifi";
      check(value(other,12001)==1,"repair changed the other transport");
     }
     result=change(provider,0,policy);
     check(result.contains("\"configured_verified\":true") && value(provider,12001)==policy,result);
    }
    check(value(provider,13002)==deny && writes(provider)==limit*2,"unrelated UID or write count changed");
    if (!provider.equals("huawei")) {
     check(!INetworkPolicyManager.Stub.wifi.get(12001)
         && !INetworkPolicyManager.Stub.mobile.get(12001),"other transport lost deny rule");
     check(INetworkPolicyManager.Stub.writes==0,"Samsung repair touched AOSP UID policy");
    }
    result=run("get",provider,"12001"); break;
   case "oem_user_scope":
    seed(provider,12001,deny); seed(provider,112001,deny);
    result=run("change",provider,"112001",Integer.toString(deny),"0","app.one,app.shared");
    check(value(provider,112001)==0 && value(provider,12001)==deny,"repair crossed Android users");
    for (String uid : new String[] {"1000","20000","99001","-1","120000","199001"}) {
     check(run("change",provider,uid,Integer.toString(deny),"0","app.one,app.shared")
       .contains("repair_unsupported"),"non-app UID written");
    }
    check(writes(provider)==1,"non-app UID changed policy"); break;
   case "oem_conflict":
    seed(provider,12001,0);
    result=change(provider,deny,0);
    check(writes(provider)==0,"stale observation changed policy"); break;
   case "oem_rollback_conflict":
    seed(provider,12001,deny);
    result=change(provider,0,deny);
    check(writes(provider)==0,"stale rollback changed policy"); break;
   case "oem_shared_identity":
    seed(provider,12001,deny);
    result=run("change",provider,"12001",Integer.toString(deny),"0","app.one");
    check(writes(provider)==0,"incomplete shared identity changed policy"); break;
   case "oem_identity_before":
    seed(provider,12001,deny); android.app.AppGlobals.changeAt=2;
    result=change(provider,deny,0);
    check(writes(provider)==0,"changed identity written after policy read"); break;
   case "oem_identity_after":
    seed(provider,12001,deny); android.app.AppGlobals.changeAt=3;
    result=change(provider,deny,0);
    check(writes(provider)==1 && value(provider,12001)==0,"identity readback fixture did not run"); break;
   case "oem_read_error":
    seed(provider,12001,deny);
    HwNetworkPolicyManager.failRead=true; INetworkPolicyManager.Stub.firewallReadFailure=true;
    result=run("inspect",provider,"12001");
    check(result.contains("observation_failed"),"failed Binder read claimed an allowed state");
    result=change(provider,deny,0);
    check(writes(provider)==0 && !result.contains("private_"),"failed read wrote or leaked details"); break;
   case "oem_write_error":
    seed(provider,12001,deny);
    HwNetworkPolicyManager.failWrite=true; INetworkPolicyManager.Stub.firewallWriteFailure=true;
    result=change(provider,deny,0);
    check(writes(provider)==0 && !result.contains("private_"),"failed write leaked details"); break;
   case "oem_readback_error":
    seed(provider,12001,deny);
    HwNetworkPolicyManager.failAfterWrite=true; INetworkPolicyManager.Stub.failAfterWrite=true;
    result=change(provider,deny,0);
    check(writes(provider)==1 && value(provider,12001)==0,"readback failure fixture did not write");
    check(!result.contains("private_"),"readback error leaked framework text"); break;
   case "oem_ignored":
    seed(provider,12001,deny);
    HwNetworkPolicyManager.ignore=true; INetworkPolicyManager.Stub.firewallIgnore=true;
    result=change(provider,deny,0);
    check(writes(provider)==1 && value(provider,12001)==deny,"ignored write repeated or changed"); break;
   case "oem_nonroot":
    seed(provider,12001,deny); android.os.Process.uid=2000;
    result=change(provider,deny,0);
    check(writes(provider)==0 && queried(provider).isEmpty(),"non-root caller opened policy");
    check(android.system.Os.calls==0,"OEM caller changed process identity"); break;
   case "oem_unavailable":
    HwNetworkPolicyManager.unavailable=true; android.os.ServiceManager.unavailable=true;
    result=run("inspect",provider,"12001"); break;
   case "oem_unknown":
    for (int policy : new int[] {-1,8,9,16,255}) {
     check(change(provider,policy,0).contains("repair_unsupported"),"unknown flags cleared");
     check(change(provider,0,policy).contains("repair_unsupported"),"unknown flags restored");
    }
    if (!provider.equals("huawei")) {
     check(change(provider,2,0).contains("repair_unsupported"),"non-boolean Samsung policy written");
    }
    check(writes(provider)==0,"unknown flags changed policy");
    result="{\"ok\":true}"; break;
   case "huawei_unknown_observation":
    seed("huawei",12001,9);
    result=run("inspect","huawei","12001");
    check(change("huawei",9,0).contains("repair_unsupported"),"unknown Huawei bits cleared");
    check(writes("huawei")==0,"unknown Huawei bits written"); break;
   case "huawei_bad_constants":
    HwNetworkPolicyManager.POLICY_HW_RESTRICT_WIFI=8;
    result=run("inspect","huawei","12001");
    check(queried("huawei").isEmpty() && writes("huawei")==0,"unknown constants used"); break;
   case "huawei_negative_observation":
    seed("huawei",12001,-1); result=run("inspect","huawei","12001"); break;
   case "huawei_transport":
    seed("huawei",12001,7);
    switch (args[1]) {
     case "missing": HwNetworkPolicyManager.binderUnavailable=true; break;
     case "false": HwNetworkPolicyManager.falseTransaction=true; break;
     case "empty": HwNetworkPolicyManager.emptyReply=true; break;
     case "extra": HwNetworkPolicyManager.extraReply=true; break;
     default: throw new AssertionError("unknown transport fixture");
    }
    result=run("inspect","huawei","12001");
    check(result.contains("observation_failed"),"unverified reply reported a healthy inspection");
    result=run("get","huawei","12001");
    check(result.contains("observation_failed"),"unverified reply reported allowed policy");
    result=change("huawei",7,0);
    check(result.contains("observation_failed") && writes("huawei")==0,"unverified reply authorized write");
    check(HwNetworkPolicyManager.wrapperReads==0,"unsafe vendor getter was used");
    check(android.os.Parcel.obtained==android.os.Parcel.recycled,"failed read leaked Parcel"); break;
   case "huawei_readback_transport":
    seed("huawei",12001,7);
    switch (args[1]) {
     case "false": HwNetworkPolicyManager.falseAfterWrite=true; break;
     case "empty": HwNetworkPolicyManager.emptyAfterWrite=true; break;
     case "extra": HwNetworkPolicyManager.extraAfterWrite=true; break;
     default: throw new AssertionError("unknown readback fixture");
    }
    result=change("huawei",7,0);
    check(writes("huawei")==1 && value("huawei",12001)==0,"readback fixture did not mutate");
    check(result.contains("observation_failed") && !result.contains("configured_verified"),
      "unverified post-write reply reported success");
    check(HwNetworkPolicyManager.wrapperReads==0,"unsafe vendor getter was used");
    check(android.os.Parcel.obtained==android.os.Parcel.recycled,"failed readback leaked Parcel"); break;
   case "huawei_bad_transaction":
    HwNetworkPolicyManager.TRANSCODE_GET_HWUIDPOLICY=-1;
    result=run("inspect","huawei","12001");
    check(queried("huawei").isEmpty() && writes("huawei")==0,"invalid transaction used"); break;
   case "oem_uid_args":
    for (String uids : new String[] {"1000","20000","99001","-1","12001,12001",
      "12001,","12001,,13002"," 12001","12001;id","2147483648","+12001","12001.0"}) {
     check(run("inspect",provider,uids).contains("invalid_request"),"invalid UID set accepted");
    }
    check(run("inspect",provider).contains("invalid_request"),"missing UID set looked empty");
    check(run("inspect","oplus","12001").contains("invalid_request"),"legacy inspect widened");
    StringBuilder tooMany=new StringBuilder();
    for (int i=0;i<129;i++) { if (i>0) tooMany.append(','); tooMany.append(10000+i); }
    check(run("inspect",provider,tooMany.toString()).contains("invalid_request"),"unbounded UID set accepted");
    check(queried(provider).isEmpty() && writes(provider)==0,"invalid selection queried policies");
    result="{\"ok\":true}"; break;
   case "strict_args":
    for (String[] request : new String[][] {{},{"change"},{"change","oplus"},
       {"change","oplus","12001","4","0","app.shared,app.one"},
       {"change","oplus","12001","4","0","app.one,app.one"},
       {"change","oplus","12001","4","0","app.one;id"}}) {
     check(run(request).contains("\"ok\":false"),"invalid request accepted");
    }
    check(OplusNetworkingControlManager.writes==0,"malformed request changed policy");
    result="{\"ok\":true}"; break;
   default: throw new AssertionError("unknown scenario");
  }
  System.out.print(result);
 }
}'''


class BridgeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="magicnet-policy-test-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        sources = [ROOT / "crates/magicnet-cli/android/NetworkPolicyBridge.java"]
        sources.append(ROOT / "crates/magicnet-cli/android/AppCatalogBridge.java")
        for name, content in {**STUBS, "io/github/magicnet/BridgeTest.java": HARNESS}.items():
            source = cls.root / name
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_text(content)
            sources.append(source)
        subprocess.run(["javac", "--release", "8", "-Xlint:-options", "-d", str(cls.root),
                        *map(str, sources)], check=True, timeout=30)

    def scenario(self, name, *args):
        result = subprocess.run(["java", "-cp", str(self.root),
                                 "io.github.magicnet.BridgeTest", name, *args],
                                check=True, capture_output=True, text=True, timeout=15)
        return json.loads(result.stdout)

    def test_app_catalog_uses_flags_for_builtin_and_updated_system_apps(self):
        result = subprocess.run(["java", "-cp", str(self.root), "io.github.magicnet.AppCatalogBridge"],
                                check=True, capture_output=True, text=True, timeout=15)
        self.assertEqual(json.loads(result.stdout), {
            "schema": 1, "scope": "owner_user", "packages": [
                {"packageName": "com.android.thirdparty", "appLabel": "Mail", "isSystem": False},
                {"packageName": "example.system", "appLabel": "Mail", "isSystem": True},
                {"packageName": "example.old", "appLabel": "example.old", "isSystem": True},
                {"packageName": "example.both", "appLabel": "Mail", "isSystem": True},
            ],
        })

    def test_inspect_remains_read_only(self):
        self.assertTrue(self.scenario("readonly")["repair_supported"])

    def test_malformed_service_is_unknown_not_empty(self):
        self.assertEqual(self.scenario("malformed")["error"], "observation_failed")

    def test_lost_service_is_unknown(self):
        self.assertEqual(self.scenario("unavailable")["error"], "observation_failed")

    def test_real_adapter_writes_and_rolls_back_only_selected_identity(self):
        self.assertTrue(self.scenario("repair_rollback")["configured_verified"])

    def test_stale_policy_is_not_overwritten(self):
        self.assertEqual(self.scenario("conflict")["error"], "policy_conflict")

    def test_entire_shared_identity_must_match(self):
        self.assertEqual(self.scenario("shared_identity")["error"], "identity_conflict")

    def test_root_is_required_for_changes(self):
        self.assertEqual(self.scenario("unprivileged")["error"], "permission_denied")

    def test_system_identity_cannot_authorize_a_change(self):
        self.assertEqual(self.scenario("system_caller")["error"], "permission_denied")

    def test_failed_identity_drop_is_redacted_and_never_writes(self):
        self.assertEqual(self.scenario("identity_drop_failure")["error"], "permission_denied")

    def test_ignored_write_is_not_reported_successful_or_retried_forever(self):
        self.assertEqual(self.scenario("readback")["error"], "repair_not_effective")

    def test_unknown_and_negative_policy_values_never_write(self):
        self.assertTrue(self.scenario("unknown")["ok"])

    def test_dynamic_uid_respects_android_users_and_excludes_sandbox(self):
        self.assertTrue(self.scenario("identity_classes")["configured_verified"])

    def test_aosp_repair_preserves_other_flags_and_exact_readback(self):
        self.assertEqual(self.scenario("android")["policy"], 4)

    def test_aosp_inspect_omits_restrictions_cleared_during_exact_readback(self):
        self.assertEqual(self.scenario("android_list_race")["entries"], [
            {"uid": 13002, "policy": 9}, {"uid": 14003, "policy": 1},
        ])

    def test_malformed_requests_do_not_write(self):
        self.assertTrue(self.scenario("strict_args")["ok"])

    def test_oem_inspection_queries_only_selected_app_uids(self):
        for provider in ("huawei", "samsung_wifi", "samsung_mobile"):
            with self.subTest(provider=provider):
                result = self.scenario("oem_inspect", provider)
                self.assertTrue(result["repair_supported"])
                self.assertEqual(result["provider"], provider)
                self.assertEqual(result["entries"], [
                    {"uid": 12001, "policy": 7 if provider == "huawei" else 1},
                    {"uid": 112001, "policy": 7 if provider == "huawei" else 1},
                ])

    def test_oem_explicit_empty_selection_is_read_only(self):
        for provider in ("huawei", "samsung_wifi", "samsung_mobile"):
            with self.subTest(provider=provider):
                self.assertEqual(self.scenario("oem_empty", provider)["entries"], [])

    def test_oem_repair_and_inverse_rollback_preserve_other_rules(self):
        for provider in ("huawei", "samsung_wifi", "samsung_mobile"):
            with self.subTest(provider=provider):
                self.assertEqual(self.scenario("oem_repair_rollback", provider)["policy"],
                                 7 if provider == "huawei" else 1)

    def test_oem_changes_remain_scoped_to_android_user_and_app_uid(self):
        for provider in ("huawei", "samsung_wifi", "samsung_mobile"):
            with self.subTest(provider=provider):
                self.assertTrue(self.scenario("oem_user_scope", provider)["configured_verified"])

    def test_oem_stale_policy_and_stale_rollback_never_write(self):
        for provider in ("huawei", "samsung_wifi", "samsung_mobile"):
            for scenario in ("oem_conflict", "oem_rollback_conflict"):
                with self.subTest(provider=provider, scenario=scenario):
                    self.assertEqual(self.scenario(scenario, provider)["error"], "policy_conflict")

    def test_oem_shared_identity_is_checked_before_and_after_write(self):
        for provider in ("huawei", "samsung_wifi", "samsung_mobile"):
            for scenario in ("oem_shared_identity", "oem_identity_before", "oem_identity_after"):
                with self.subTest(provider=provider, scenario=scenario):
                    self.assertEqual(self.scenario(scenario, provider)["error"], "identity_conflict")

    def test_oem_framework_failures_are_redacted_and_never_report_allowed(self):
        for provider in ("huawei", "samsung_wifi", "samsung_mobile"):
            for scenario, error in (("oem_read_error", "observation_failed"),
                                    ("oem_write_error", "permission_denied"),
                                    ("oem_readback_error", "observation_failed"),
                                    ("oem_unavailable", "observation_failed")):
                with self.subTest(provider=provider, scenario=scenario):
                    self.assertEqual(self.scenario(scenario, provider)["error"], error)

    def test_oem_ignored_writes_never_report_success_or_loop_writes(self):
        for provider in ("huawei", "samsung_wifi", "samsung_mobile"):
            with self.subTest(provider=provider):
                self.assertEqual(self.scenario("oem_ignored", provider)["error"], "repair_not_effective")

    def test_oem_nonroot_callers_cannot_open_a_write_operation(self):
        for provider in ("huawei", "samsung_wifi", "samsung_mobile"):
            with self.subTest(provider=provider):
                self.assertEqual(self.scenario("oem_nonroot", provider)["error"], "permission_denied")

    def test_oem_unknown_policy_values_never_write_in_either_direction(self):
        for provider in ("huawei", "samsung_wifi", "samsung_mobile"):
            with self.subTest(provider=provider):
                self.assertTrue(self.scenario("oem_unknown", provider)["ok"])

    def test_huawei_unknown_observed_flags_are_preserved_for_diagnosis(self):
        self.assertEqual(self.scenario("huawei_unknown_observation")["entries"], [
            {"uid": 12001, "policy": 9},
        ])

    def test_huawei_changed_named_constants_disable_provider(self):
        self.assertEqual(self.scenario("huawei_bad_constants")["error"], "provider_unsupported")

    def test_huawei_negative_policy_is_unknown_not_allowed(self):
        self.assertEqual(self.scenario("huawei_negative_observation")["error"], "observation_failed")

    def test_huawei_requires_a_live_binder_and_exact_successful_reply(self):
        for mode in ("missing", "false", "empty", "extra"):
            with self.subTest(mode=mode):
                self.assertEqual(self.scenario("huawei_transport", mode)["error"],
                                 "observation_failed")

    def test_huawei_empty_or_rejected_post_write_replies_never_verify_repair(self):
        for mode in ("false", "empty", "extra"):
            with self.subTest(mode=mode):
                self.assertEqual(self.scenario("huawei_readback_transport", mode)["error"],
                                 "observation_failed")

    def test_huawei_invalid_named_transaction_is_unsupported(self):
        self.assertEqual(self.scenario("huawei_bad_transaction")["error"], "provider_unsupported")

    def test_huawei_missing_named_transport_fields_disable_provider(self):
        for field in ("TRANSCODE_GET_HWUIDPOLICY", "mNetworkPolicyManagerService"):
            with self.subTest(field=field), tempfile.TemporaryDirectory(
                    prefix="magicnet-policy-huawei-capability-") as raw:
                root = Path(raw)
                sources = [ROOT / "crates/magicnet-cli/android/NetworkPolicyBridge.java"]
                for name, content in STUBS.items():
                    if name == "android/net/HwNetworkPolicyManager.java":
                        content = content.replace(field, "missing_" + field)
                    source = root / name
                    source.parent.mkdir(parents=True, exist_ok=True)
                    source.write_text(content)
                    sources.append(source)
                subprocess.run(["javac", "--release", "8", "-Xlint:-options", "-d", raw,
                                *map(str, sources)], check=True, timeout=30)
                result = subprocess.run(["java", "-cp", raw,
                    "io.github.magicnet.NetworkPolicyBridge", "inspect", "huawei", "12001"],
                    check=True, capture_output=True, text=True, timeout=15)
                self.assertEqual(json.loads(result.stdout)["error"], "provider_unsupported")

    def test_oem_uid_arguments_are_bounded_and_validated_before_query(self):
        for provider in ("huawei", "samsung_wifi", "samsung_mobile"):
            with self.subTest(provider=provider):
                self.assertTrue(self.scenario("oem_uid_args", provider)["ok"])

    def test_oem_missing_or_changed_getters_and_setters_use_runtime_capability_checks(self):
        for capability in ("get", "set", "get_type", "set_type"):
            with self.subTest(capability=capability), tempfile.TemporaryDirectory(
                    prefix="magicnet-policy-capability-") as raw:
                root = Path(raw)
                sources = [ROOT / "crates/magicnet-cli/android/NetworkPolicyBridge.java"]
                replacements = {
                    "android/net/HwNetworkPolicyManager.java": (
                        f"{capability}HwUidPolicy", f"missing{capability.title()}HwUidPolicy"),
                    "android/net/INetworkPolicyManager.java": (
                        f"{capability}FirewallRule", f"missing{capability.title()}FirewallRule"),
                }
                for name, content in STUBS.items():
                    if capability == "get_type":
                        content = content.replace("public int getHwUidPolicy", "public long getHwUidPolicy")
                        content = content.replace("boolean getFirewallRule", "Boolean getFirewallRule")
                    elif capability == "set_type":
                        content = content.replace("public void setHwUidPolicy", "public int setHwUidPolicy")
                        content = content.replace("void setFirewallRule", "int setFirewallRule")
                        content = content.replace("if (failAfterWrite) failRead=true;",
                                                  "if (failAfterWrite) failRead=true; return 0;")
                        content = content.replace("if (failAfterWrite) firewallReadFailure=true;",
                                                  "if (failAfterWrite) firewallReadFailure=true; return 0;")
                    elif name in replacements:
                        content = content.replace(*replacements[name])
                    source = root / name
                    source.parent.mkdir(parents=True, exist_ok=True)
                    source.write_text(content)
                    sources.append(source)
                subprocess.run(["javac", "--release", "8", "-Xlint:-options", "-d", raw,
                                *map(str, sources)], check=True, timeout=30)
                for provider in ("huawei", "samsung_wifi", "samsung_mobile"):
                    for request in (("inspect", provider, "12001"),
                                    ("change", provider, "12001", "1", "0", "app.one,app.shared")):
                        with self.subTest(capability=capability, request=request):
                            result = subprocess.run(["java", "-cp", raw,
                                "io.github.magicnet.NetworkPolicyBridge", *request],
                                check=True, capture_output=True, text=True, timeout=15)
                            observed = json.loads(result.stdout)
                            if capability in ("get", "get_type"):
                                self.assertEqual(observed["error"], "provider_unsupported")
                            elif request[0] == "inspect":
                                self.assertTrue(observed["ok"])
                                self.assertFalse(observed["repair_supported"])
                            else:
                                self.assertEqual(observed["error"], "repair_unsupported")

    def test_missing_framework_is_unsupported(self):
        with tempfile.TemporaryDirectory(prefix="magicnet-policy-missing-") as raw:
            subprocess.run(["javac", "--release", "8", "-Xlint:-options", "-d", raw,
                            str(ROOT / "crates/magicnet-cli/android/NetworkPolicyBridge.java")],
                           check=True, timeout=30)
            result = subprocess.run(["java", "-cp", raw,
                                     "io.github.magicnet.NetworkPolicyBridge", "inspect", "oplus"],
                                    check=True, capture_output=True, text=True, timeout=15)
            self.assertEqual(json.loads(result.stdout)["error"], "provider_unsupported")


if __name__ == "__main__":
    unittest.main()
