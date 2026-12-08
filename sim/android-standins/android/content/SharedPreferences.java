package android.content;
public interface SharedPreferences {
    boolean contains(String key);
    String getString(String key, String def);
    Editor edit();
    interface Editor { Editor putString(String k, String v); Editor remove(String k); Editor clear(); void apply(); boolean commit(); }
}
