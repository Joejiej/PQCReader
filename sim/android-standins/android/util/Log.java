package android.util;
/** Desktop stand-in: errors and warnings go to stderr so that phone-side failures are visible in the simulation. */
public class Log {
    public static volatile boolean VERBOSE = false;
    private static int out(String lvl, String tag, String msg, Throwable t) {
        if (VERBOSE || lvl.equals("E") || lvl.equals("W")) {
            System.err.println("[phone " + lvl + "/" + tag + "] " + msg);
            if (t != null) t.printStackTrace();
        }
        return 0;
    }
    public static int d(String a, String b) { return out("D", a, b, null); }
    public static int i(String a, String b) { return out("I", a, b, null); }
    public static int w(String a, String b) { return out("W", a, b, null); }
    public static int w(String a, String b, Throwable t) { return out("W", a, b, t); }
    public static int e(String a, String b) { return out("E", a, b, null); }
    public static int e(String a, String b, Throwable t) { return out("E", a, b, t); }
}
