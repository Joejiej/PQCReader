package android.nfc.cardemulation;
public abstract class HostApduService extends android.app.Service {
    public android.os.IBinder onBind(android.content.Intent intent) { return null; }
    public abstract byte[] processCommandApdu(byte[] apdu, android.os.Bundle extras);
    public abstract void onDeactivated(int reason);
}
