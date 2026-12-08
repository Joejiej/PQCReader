package android.app;
public abstract class Service extends android.content.Context {
    public void onCreate() { }
    public abstract android.os.IBinder onBind(android.content.Intent intent);
}
