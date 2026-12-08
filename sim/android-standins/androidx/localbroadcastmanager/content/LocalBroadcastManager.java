package androidx.localbroadcastmanager.content;
public class LocalBroadcastManager {
    public static LocalBroadcastManager getInstance(android.content.Context c) { return new LocalBroadcastManager(); }
    public boolean sendBroadcast(android.content.Intent i) { return true; }
}
