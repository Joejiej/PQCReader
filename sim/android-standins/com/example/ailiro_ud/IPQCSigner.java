package com.example.ailiro_ud;
/** Stand-in for the class the Android build generates from IPQCSigner.aidl (same interface, in-process call). */
public interface IPQCSigner extends android.os.IInterface {
    byte[] sign(byte[] rawPrivKey, byte[] message) throws android.os.RemoteException;
    abstract class Stub extends android.os.Binder implements IPQCSigner {
        public static IPQCSigner asInterface(android.os.IBinder b) { return (IPQCSigner) b; }
        public android.os.IBinder asBinder() { return this; }
    }
}
