package android.content;
public class Intent {
    public final Class<?> target; public final String action;
    public Intent(Context c, Class<?> cls) { this.target = cls; this.action = null; }
    public Intent(String action) { this.target = null; this.action = action; }
    public Intent putExtra(String k, String v) { return this; }
    public String getStringExtra(String k) { return null; }
}
