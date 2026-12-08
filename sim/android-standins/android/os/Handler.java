package android.os;
/** Desktop stand-in: delayed tasks are dropped (the only one in the protocol path kills the signer process). */
public class Handler {
    public Handler() { } public Handler(Looper l) { }
    public boolean post(Runnable r) { r.run(); return true; }
    public boolean postDelayed(Runnable r, long ms) { return true; }
}
