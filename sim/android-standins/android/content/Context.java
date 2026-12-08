package android.content;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Desktop stand-in for the Android application context.
 * - SharedPreferences are kept in memory.
 * - bindService() instantiates the requested Service in this JVM and delivers its binder
 *   on a separate thread, as Android delivers onServiceConnected asynchronously.
 */
public class Context {
    public static final int MODE_PRIVATE = 0;
    public static final int BIND_AUTO_CREATE = 1;
    private static final Map<String, MemPrefs> PREFS = new ConcurrentHashMap<>();
    public static volatile java.io.File assetDir;

    public Context getApplicationContext() { return this; }
    public String getPackageName() { return "com.example.ailiro_ud"; }
    public android.content.res.AssetManager getAssets() { return new android.content.res.AssetManager(assetDir); }
    public android.content.res.Resources getResources() { return new android.content.res.Resources(); }
    public SharedPreferences getSharedPreferences(String name, int mode) { return PREFS.computeIfAbsent(name, k -> new MemPrefs()); }

    public boolean bindService(Intent intent, ServiceConnection conn, int flags) {
        new Thread(() -> {
            try {
                android.app.Service s = (android.app.Service) intent.target.getDeclaredConstructor().newInstance();
                s.onCreate();
                conn.onServiceConnected(new ComponentName(), s.onBind(intent));
            } catch (Exception e) { e.printStackTrace(); }
        }, "sim-binder").start();
        return true;
    }
    public void unbindService(ServiceConnection conn) { }

    static class MemPrefs implements SharedPreferences, SharedPreferences.Editor {
        private final Map<String, String> m = new ConcurrentHashMap<>();
        public boolean contains(String k) { return m.containsKey(k); }
        public String getString(String k, String d) { String v = m.get(k); return v == null ? d : v; }
        public Editor edit() { return this; }
        public Editor putString(String k, String v) { m.put(k, v); return this; }
        public Editor remove(String k) { m.remove(k); return this; }
        public Editor clear() { m.clear(); return this; }
        public void apply() { }
        public boolean commit() { return true; }
    }
}
