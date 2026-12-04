package io.aegis.mail;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;
import android.os.*;
import java.util.concurrent.Semaphore;

public final class ManagementProvider extends ContentProvider {
    static { System.loadLibrary("aegis_relay"); }
    private static final Semaphore active=new Semaphore(2);
    @Override public boolean onCreate(){return true;}
    static final class Exchange {
        private final IBinder client;
        Exchange(IBinder client){this.client=client;}
        byte[] request(byte[] question) throws RemoteException {
            Parcel data=Parcel.obtain(),reply=Parcel.obtain();
            try {
                data.writeByteArray(question);
                if(!client.transact(IBinder.FIRST_CALL_TRANSACTION,data,reply,0)) throw new RemoteException();
                reply.readException();
                byte[] result=reply.createByteArray();
                if(result==null || result.length>8192) throw new IllegalArgumentException();
                return result;
            } finally {data.recycle();reply.recycle();}
        }
        native byte[] perform(String host,String port,byte[] pem);
    }
    @Override public Bundle call(String method,String arg,Bundle extras) {
        if(Binder.getCallingUid()!=android.os.Process.myUid() || !"exchange".equals(method) ||
            extras==null || !active.tryAcquire()) throw new SecurityException();
        try {
            IBinder callback=extras.getBinder("client");
            byte[] pem=extras.getByteArray("pem");
            String host=extras.getString("host"), port=extras.getString("port");
            if(callback==null || pem==null || pem.length>2048 || host==null || port==null ||
               !host.matches("[A-Za-z0-9.-]{1,253}") || !port.matches("[0-9]{1,5}")) throw new IllegalArgumentException();
            long identity=Binder.clearCallingIdentity();
            byte[] result;
            try { result=new Exchange(callback).perform(host,port,pem); }
            finally { Binder.restoreCallingIdentity(identity); }
            Bundle out=new Bundle();
            out.putByteArray("response",result);
            return out;
        } finally {active.release();}
    }
    @Override public Cursor query(Uri u,String[] p,String s,String[] a,String o){throw new UnsupportedOperationException();}
    @Override public String getType(Uri u){return null;}
    @Override public Uri insert(Uri u,ContentValues v){throw new UnsupportedOperationException();}
    @Override public int delete(Uri u,String s,String[] a){throw new UnsupportedOperationException();}
    @Override public int update(Uri u,ContentValues v,String s,String[] a){throw new UnsupportedOperationException();}
}
