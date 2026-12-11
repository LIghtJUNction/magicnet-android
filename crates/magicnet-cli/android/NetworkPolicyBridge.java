package io.github.magicnet;

import java.lang.reflect.Method;
import java.lang.reflect.InvocationTargetException;
import java.util.Arrays;
import java.util.Map;
import java.util.TreeMap;

/** Root-only framework bridge. This internal protocol is consumed by magicnet-cli. */
public final class NetworkPolicyBridge {
    private NetworkPolicyBridge() {}

    interface Provider {
        Map<Integer, Integer> snapshot() throws Exception;
        int policy(int uid) throws Exception;
        boolean writable();
        void set(int uid, int value) throws Exception;
    }

    static Method setter(Class<?> api) {
        return setter(api, "setUidPolicy", int.class);
    }

    static Method setter(Class<?> api, String name, Class<?> valueType) {
        try {
            Method method = api.getMethod(name, int.class, valueType);
            return method.getReturnType() == void.class ? method : null;
        } catch (NoSuchMethodException e) {
            return null;
        }
    }

    static Object networkPolicyManager() throws Exception {
        Class<?> services = Class.forName("android.os.ServiceManager");
        Object binder = services.getMethod("getService", String.class).invoke(null, "netpolicy");
        if (binder == null) throw new IllegalStateException("service_unavailable");
        Object manager = Class.forName("android.net.INetworkPolicyManager$Stub")
                .getMethod("asInterface", Class.forName("android.os.IBinder")).invoke(null, binder);
        if (manager == null) throw new IllegalStateException("service_unavailable");
        return manager;
    }

    static Method getter(Class<?> api, String name, Class<?> resultType) throws Exception {
        Method method = api.getMethod(name, int.class);
        if (method.getReturnType() != resultType) throw new NoSuchMethodException();
        return method;
    }

    static int[] selectedUids(String input) {
        if (input.isEmpty()) return new int[0];
        String[] values = input.split(",", -1);
        if (values.length > 128) throw new NumberFormatException();
        int[] result = new int[values.length];
        for (int i = 0; i < values.length; i++) {
            if (!values[i].matches("[0-9]{1,10}")) throw new NumberFormatException();
            result[i] = Integer.parseInt(values[i]);
            if (!appUid(result[i])) throw new NumberFormatException();
        }
        Arrays.sort(result);
        for (int i = 1; i < result.length; i++) {
            if (result[i - 1] == result[i]) throw new NumberFormatException();
        }
        return result;
    }

    abstract static class SelectedProvider implements Provider {
        final int[] uids;

        SelectedProvider(int[] uids) { this.uids = uids.clone(); }

        public Map<Integer, Integer> snapshot() throws Exception {
            Map<Integer, Integer> values = new TreeMap<>();
            for (int uid : uids) {
                int value = policy(uid);
                if (value < 0) throw new IllegalStateException("unknown_schema");
                if (value != 0) values.put(uid, value);
            }
            return values;
        }
    }

    static final class HuaweiProvider extends SelectedProvider {
        final Object manager;
        final Object binder;
        final int readTransaction;
        final Method obtainParcel;
        final Method writeInt;
        final Method transact;
        final Method dataSize;
        final Method dataPosition;
        final Method readInt;
        final Method recycle;
        final Method write;

        HuaweiProvider(int[] uids) throws Exception {
            super(uids);
            Class<?> type = Class.forName("android.net.HwNetworkPolicyManager");
            String[] flags = {"POLICY_HW_RESTRICT_MOBILE", "POLICY_HW_RESTRICT_WIFI",
                              "POLICY_HW_RESTRICT_ROAMING_MOBILE"};
            for (int i = 0; i < flags.length; i++) {
                Object value;
                try { value = type.getField(flags[i]).get(null); }
                catch (NoSuchFieldException e) { throw new NoSuchMethodException(); }
                if (!Integer.valueOf(1 << i).equals(value)) throw new NoSuchMethodException();
            }
            getter(type, "getHwUidPolicy", int.class);
            write = setter(type, "setHwUidPolicy", int.class);
            // The vendor wrapper ignores transact(false) and reads an int from
            // the reply regardless of its size. Use the device's named protocol
            // constant and require an actual single-int reply, never a guessed
            // transaction number or an empty Parcel interpreted as policy zero.
            Object transaction;
            try { transaction = type.getField("TRANSCODE_GET_HWUIDPOLICY").get(null); }
            catch (NoSuchFieldException e) { throw new NoSuchMethodException(); }
            if (!(transaction instanceof Integer) || (Integer) transaction <= 0) {
                throw new NoSuchMethodException();
            }
            readTransaction = (Integer) transaction;
            Class<?> parcel = Class.forName("android.os.Parcel");
            Class<?> binderType = Class.forName("android.os.IBinder");
            obtainParcel = parcel.getMethod("obtain");
            writeInt = parcel.getMethod("writeInt", int.class);
            transact = binderType.getMethod("transact", int.class, parcel, parcel, int.class);
            dataSize = parcel.getMethod("dataSize");
            dataPosition = parcel.getMethod("dataPosition");
            readInt = parcel.getMethod("readInt");
            recycle = parcel.getMethod("recycle");
            if (obtainParcel.getReturnType() != parcel || writeInt.getReturnType() != void.class
                    || transact.getReturnType() != boolean.class
                    || dataSize.getReturnType() != int.class || dataPosition.getReturnType() != int.class
                    || readInt.getReturnType() != int.class || recycle.getReturnType() != void.class) {
                throw new NoSuchMethodException();
            }
            Class<?> looper = Class.forName("android.os.Looper");
            if (looper.getMethod("myLooper").invoke(null) == null) {
                looper.getMethod("prepare").invoke(null);
            }
            Class<?> thread = Class.forName("android.app.ActivityThread");
            Object current = thread.getMethod("currentActivityThread").invoke(null);
            if (current == null) current = thread.getMethod("systemMain").invoke(null);
            if (current == null) throw new IllegalStateException("service_unavailable");
            Object context = thread.getMethod("getSystemContext").invoke(current);
            manager = type.getMethod("from", Class.forName("android.content.Context"))
                    .invoke(null, context);
            if (!type.isInstance(manager)) throw new IllegalStateException("service_unavailable");
            try { binder = type.getField("mNetworkPolicyManagerService").get(manager); }
            catch (NoSuchFieldException e) { throw new NoSuchMethodException(); }
            if (!binderType.isInstance(binder)) throw new IllegalStateException("service_unavailable");
        }

        public int policy(int uid) throws Exception {
            Object request = obtainParcel.invoke(null);
            Object reply = null;
            try {
                reply = obtainParcel.invoke(null);
                if (request == null || reply == null) throw new IllegalStateException("observation_failed");
                writeInt.invoke(request, uid);
                Object accepted = transact.invoke(binder, readTransaction, request, reply, 0);
                if (!Boolean.TRUE.equals(accepted)
                        || !Integer.valueOf(Integer.BYTES).equals(dataSize.invoke(reply))
                        || !Integer.valueOf(0).equals(dataPosition.invoke(reply))) {
                    throw new IllegalStateException("observation_failed");
                }
                Object value = readInt.invoke(reply);
                if (!(value instanceof Integer) || (Integer) value < 0) {
                    throw new IllegalStateException("unknown_schema");
                }
                return (Integer) value;
            } finally {
                try {
                    if (reply != null) recycle.invoke(reply);
                } finally {
                    if (request != null) recycle.invoke(request);
                }
            }
        }

        public boolean writable() { return write != null; }

        public void set(int uid, int value) throws Exception {
            if (write == null) throw new NoSuchMethodException();
            write.invoke(manager, uid, value);
        }
    }

    static final class SamsungProvider extends SelectedProvider {
        final Object manager;
        final Method read;
        final Method write;

        SamsungProvider(int[] uids, boolean wifi) throws Exception {
            super(uids);
            Class<?> type = Class.forName("android.net.INetworkPolicyManager");
            String suffix = wifi ? "Wifi" : "MobileData";
            // Use the Binder interface. The Samsung public wrapper converts a
            // failed read into true, which would incorrectly claim access.
            read = getter(type, "getFirewallRule" + suffix, boolean.class);
            write = setter(type, "setFirewallRule" + suffix, boolean.class);
            manager = networkPolicyManager();
        }

        public int policy(int uid) throws Exception {
            Object value = read.invoke(manager, uid);
            if (!(value instanceof Boolean)) throw new IllegalStateException("unknown_schema");
            return (Boolean) value ? 0 : 1;
        }

        public boolean writable() { return write != null; }

        public void set(int uid, int value) throws Exception {
            if (write == null) throw new NoSuchMethodException();
            write.invoke(manager, uid, value == 0);
        }
    }

    static final class OplusProvider implements Provider {
        final Object manager;
        final Method read;
        final Method write;

        OplusProvider() throws Exception {
            Class<?> type = Class.forName("android.net.OplusNetworkingControlManager");
            manager = type.getMethod("getOplusNetworkingControlManager").invoke(null);
            read = type.getMethod("getPolicyList");
            write = setter(type);
            if (manager == null) throw new IllegalStateException("service_unavailable");
        }

        public Map<Integer, Integer> snapshot() throws Exception {
            Object value = read.invoke(manager);
            if (!(value instanceof Map)) throw new IllegalStateException("observation_failed");
            Map<?, ?> raw = (Map<?, ?>) value;
            if (raw.size() > 16384) throw new IllegalStateException("observation_too_large");
            Map<Integer, Integer> result = new TreeMap<>();
            for (Map.Entry<?, ?> item : raw.entrySet()) {
                if (!(item.getKey() instanceof Integer) || !(item.getValue() instanceof Integer)) {
                    throw new IllegalStateException("unknown_schema");
                }
                int uid = (Integer) item.getKey();
                int policy = (Integer) item.getValue();
                if (uid < 0 || policy < 0) throw new IllegalStateException("unknown_schema");
                result.put(uid, policy);
            }
            return result;
        }

        public int policy(int uid) throws Exception {
            Integer value = snapshot().get(uid);
            return value == null ? 0 : value;
        }

        public boolean writable() { return write != null; }

        public void set(int uid, int value) throws Exception {
            if (write == null) throw new NoSuchMethodException();
            write.invoke(manager, uid, value);
        }
    }

    static final class AndroidProvider implements Provider {
        final Object manager;
        final Method query;
        final Method list;
        final Method write;

        AndroidProvider() throws Exception {
            Class<?> services = Class.forName("android.os.ServiceManager");
            Object binder = services.getMethod("getService", String.class).invoke(null, "netpolicy");
            if (binder == null) throw new IllegalStateException("service_unavailable");
            Class<?> stub = Class.forName("android.net.INetworkPolicyManager$Stub");
            manager = stub.getMethod("asInterface", Class.forName("android.os.IBinder"))
                    .invoke(null, binder);
            if (manager == null) throw new IllegalStateException("service_unavailable");
            Class<?> api = Class.forName("android.net.INetworkPolicyManager");
            query = api.getMethod("getUidPolicy", int.class);
            list = api.getMethod("getUidsWithPolicy", int.class);
            write = setter(api);
        }

        public int policy(int uid) throws Exception {
            Object value = query.invoke(manager, uid);
            if (!(value instanceof Integer) || (Integer) value < 0) {
                throw new IllegalStateException("unknown_schema");
            }
            return (Integer) value;
        }

        public Map<Integer, Integer> snapshot() throws Exception {
            Object value = list.invoke(manager, 1); // POLICY_REJECT_METERED_BACKGROUND
            if (!(value instanceof int[])) throw new IllegalStateException("observation_failed");
            int[] uids = (int[]) value;
            if (uids.length > 16384) throw new IllegalStateException("observation_too_large");
            Map<Integer, Integer> result = new TreeMap<>();
            for (int uid : uids) {
                if (uid < 0 || result.containsKey(uid)) {
                    throw new IllegalStateException("unknown_schema");
                }
                result.put(uid, policy(uid));
            }
            // The deny may be cleared between enumeration and exact readback.
            // Retain unknown flags only when the observed reject bit is still set.
            result.entrySet().removeIf(entry -> (entry.getValue() & 1) == 0);
            return result;
        }

        public boolean writable() { return write != null; }

        public void set(int uid, int value) throws Exception {
            if (write == null) throw new NoSuchMethodException();
            write.invoke(manager, uid, value);
        }
    }

    static String inspect(String provider, Provider backend) throws Exception {
        Map<Integer, Integer> values = backend.snapshot();
        StringBuilder out = new StringBuilder("{\"schema\":1,\"ok\":true,\"provider\":\"")
                .append(provider).append("\",\"repair_supported\":")
                .append(backend.writable()).append(",\"entries\":[");
        boolean first = true;
        for (Map.Entry<Integer, Integer> entry : values.entrySet()) {
            if (!first) out.append(',');
            first = false;
            out.append("{\"uid\":").append(entry.getKey()).append(",\"policy\":")
                    .append(entry.getValue()).append('}');
        }
        return out.append("]}").toString();
    }

    static boolean appUid(int uid) {
        int appId = uid % 100000;
        // Exclude system, SDK sandbox and isolated identities, on every Android user.
        return uid >= 0 && appId >= 10000 && appId <= 19999;
    }

    static int allowedTarget(String provider, int value) {
        if (provider.equals("oplus") && (value == 1 || value == 2 || value == 4)) return 0;
        // Preserve ALLOW_METERED_BACKGROUND. Unknown flags never get erased.
        if (provider.equals("android") && (value == 1 || value == 5)) return value & ~1;
        if (provider.equals("huawei") && value >= 1 && value <= 7) return 0;
        if ((provider.equals("samsung_wifi") || provider.equals("samsung_mobile")) && value == 1) return 0;
        return -1;
    }

    static boolean samePackages(int uid, String expected) throws Exception {
        String[] names = expected.split(",", -1);
        if (names.length == 0 || names.length > 128) return false;
        for (int i = 0; i < names.length; i++) {
            if (!names[i].matches("[A-Za-z0-9_]+(\\.[A-Za-z0-9_]+)+")
                    || names[i].length() > 255
                    || (i > 0 && names[i - 1].compareTo(names[i]) >= 0)) return false;
        }
        Object pm = Class.forName("android.app.AppGlobals").getMethod("getPackageManager")
                .invoke(null);
        Object value = Class.forName("android.content.pm.IPackageManager")
                .getMethod("getPackagesForUid", int.class).invoke(pm, uid);
        if (!(value instanceof String[])) return false;
        String[] actual = ((String[]) value).clone();
        Arrays.sort(actual);
        return Arrays.equals(names, actual);
    }

    static String current(String provider, Provider backend, int uid) throws Exception {
        if (!appUid(uid)) return error("invalid_request");
        return "{\"schema\":1,\"ok\":true,\"provider\":\"" + provider
                + "\",\"uid\":" + uid + ",\"policy\":" + backend.policy(uid)
                + ",\"repair_supported\":" + backend.writable() + "}";
    }

    static String change(String provider, Provider backend, int uid, int before, int after,
                         String packages, boolean rootAuthorized) throws Exception {
        if (!appUid(uid) || before < 0 || after < 0
                || !(allowedTarget(provider, before) == after
                || allowedTarget(provider, after) == before)) return error("repair_unsupported");
        if (!rootAuthorized) return error("permission_denied");
        if (!backend.writable()) return error("repair_unsupported");
        if (!samePackages(uid, packages)) return error("identity_conflict");
        int actual = backend.policy(uid);
        if (actual != before) return error("policy_conflict");
        // Recheck identity immediately before writing. Binder has no atomic CAS;
        // this detects observed conflicts, not races with an external policy writer.
        if (!samePackages(uid, packages)) return error("identity_conflict");
        backend.set(uid, after);
        for (int i = 0; i < 10; i++) {
            if (!samePackages(uid, packages)) return error("identity_conflict");
            actual = backend.policy(uid);
            if (actual == after) {
                return "{\"schema\":1,\"ok\":true,\"provider\":\"" + provider
                        + "\",\"uid\":" + uid + ",\"policy\":" + after
                        + ",\"configured_verified\":true}";
            }
            if (actual != before) return error("policy_conflict");
            Thread.sleep(100);
        }
        return error("repair_not_effective");
    }

    static String error(String code) {
        return "{\"schema\":1,\"ok\":false,\"error\":\"" + code + "\"}";
    }

    public static void main(String[] args) {
        String result;
        try {
            boolean inspect = (args.length == 2 || args.length == 3) && args[0].equals("inspect");
            boolean get = args.length == 3 && args[0].equals("get");
            boolean change = args.length == 6 && args[0].equals("change");
            boolean selected = args.length > 1 && (args[1].equals("huawei")
                    || args[1].equals("samsung_wifi") || args[1].equals("samsung_mobile"));
            if (!(inspect || get || change)
                    || !(args[1].equals("oplus") || args[1].equals("android") || selected)
                    || (inspect && ((selected && args.length != 3) || (!selected && args.length != 2)))) {
                result = error("invalid_request");
            } else {
                int[] uids = selected && inspect ? selectedUids(args[2]) : new int[0];
                boolean rootAuthorized = false;
                if (change) {
                    Object caller = Class.forName("android.os.Process").getMethod("myUid").invoke(null);
                    rootAuthorized = Integer.valueOf(0).equals(caller);
                    if (!rootAuthorized) {
                        System.out.println(error("permission_denied"));
                        return;
                    }
                    if (args[1].equals("oplus")) {
                        // Oplus rejects root's null package identity. Use Android's
                        // reserved system identity in this short-lived, root-started
                        // bridge, before opening any framework Binder connection.
                        // Never change the CLI parent's credentials or regain root.
                        Class<?> os = Class.forName("android.system.Os");
                        os.getMethod("setgid", int.class).invoke(null, 1000);
                        os.getMethod("setuid", int.class).invoke(null, 1000);
                        Object effective = Class.forName("android.os.Process").getMethod("myUid").invoke(null);
                        if (!Integer.valueOf(1000).equals(effective)) {
                            System.out.println(error("permission_denied"));
                            return;
                        }
                    }
                }
                Provider backend;
                switch (args[1]) {
                    case "oplus": backend = new OplusProvider(); break;
                    case "android": backend = new AndroidProvider(); break;
                    case "huawei": backend = new HuaweiProvider(uids); break;
                    default: backend = new SamsungProvider(uids, args[1].equals("samsung_wifi"));
                }
                if (inspect) {
                    result = inspect(args[1], backend);
                } else if (get) {
                    result = current(args[1], backend, Integer.parseInt(args[2]));
                } else {
                    result = change(args[1], backend, Integer.parseInt(args[2]),
                            Integer.parseInt(args[3]), Integer.parseInt(args[4]), args[5], rootAuthorized);
                }
            }
        } catch (ClassNotFoundException | NoSuchMethodException e) {
            result = error("provider_unsupported");
        } catch (NumberFormatException e) {
            result = error("invalid_request");
        } catch (Throwable e) {
            // Do not expose exception messages, framework dumps or private identifiers.
            while (e instanceof InvocationTargetException && e.getCause() != null) e = e.getCause();
            result = error(e instanceof SecurityException ? "permission_denied" : "observation_failed");
        }
        System.out.println(result);
    }
}
