package android.content.res;
public class AssetManager {
    private final java.io.File dir;
    public AssetManager(java.io.File dir) { this.dir = dir; }
    public java.io.InputStream open(String p) throws java.io.IOException { return new java.io.FileInputStream(new java.io.File(dir, p)); }
    public String[] list(String p) { return new String[0]; }
}
