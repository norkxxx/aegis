package io.aegis.messenger;

import android.app.*;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.os.UserManager;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.*;

/** Runs in :inbox. This process never opens the vault or receives a PIN. */
public final class DeliveryService extends Service {
    private static final String SERVICE="inbox-service", EVENTS="inbox-events";
    private static final byte[] EMPTY={};
    private final ScheduledExecutorService jobs=Executors.newSingleThreadScheduledExecutor();
    private String dir;
    private byte[] network=EMPTY;
    private long nextNetworkCheck;
    private byte[] networkHint(){
        long now=android.os.SystemClock.elapsedRealtime();
        if(now>=nextNetworkCheck){
            nextNetworkCheck=now+5000;
            network=EMPTY;
            if(new File(dir,"mapping-request").isFile()){
                try {network=LocalRoute.describe(this).getBytes(StandardCharsets.US_ASCII);}
                catch(RuntimeException unavailable){/* The current network can disappear during lookup. */}
            }
        }
        return network;
    }
    static String directory(Context c){
        return new File(c.createDeviceProtectedStorageContext().getFilesDir(),"sealed-inbox").getAbsolutePath();
    }
    static void restore(Context c){
        if(new File(directory(c),"local").isFile())c.startForegroundService(new Intent(c,DeliveryService.class));
    }
    @Override public void onCreate(){
        super.onCreate();dir=directory(this);
        NotificationManager m=getSystemService(NotificationManager.class);
        m.createNotificationChannel(new NotificationChannel(SERVICE,"Фоновый приём",NotificationManager.IMPORTANCE_LOW));
        m.createNotificationChannel(new NotificationChannel(EVENTS,"Сообщения и звонки",NotificationManager.IMPORTANCE_HIGH));
        Notification n=new Notification.Builder(this,SERVICE).setContentTitle("Aegis").setSmallIcon(R.drawable.delivery_status).setOngoing(true).build();
        if(Build.VERSION.SDK_INT>=34)startForeground(43119,n,ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING);
        else startForeground(43119,n);
        jobs.scheduleWithFixedDelay(this::tick,0,2,TimeUnit.SECONDS);
    }
    private void tick(){
        try{
            if(!new File(dir,"local").isFile()){stopSelf();return;}
            if(getSystemService(UserManager.class).isUserUnlocked()){
                File vault=new File(getFilesDir(),"profile.aegis");
                if(!vault.isFile()||NativeBridge.blocked(vault.getAbsolutePath())){
                    NativeBridge.enroll(dir,EMPTY,38,EMPTY);
                    if(!vault.isFile())NativeBridge.enroll(dir,EMPTY,40,EMPTY);
                    stopSelf();return;
                }
            }
            NativeBridge.enroll(dir,EMPTY,36,networkHint());
            NotificationManager manager=getSystemService(NotificationManager.class);
            NotificationChannel channel=manager.getNotificationChannel(EVENTS);
            if(!manager.areNotificationsEnabled() || channel==null ||
                    channel.getImportance()==NotificationManager.IMPORTANCE_NONE)return;
            for(int i=0;i<32;i++){
                byte[] event=NativeBridge.enroll(dir,EMPTY,37,EMPTY);if(event.length==0)break;
                String record=new String(event,StandardCharsets.UTF_8);
                int separator=record.indexOf('\n');
                if(separator<=0)return;
                String eventID=record.substring(0,separator);
                String text=record.substring(separator+1);
                Intent open=new Intent(this,MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP|Intent.FLAG_ACTIVITY_SINGLE_TOP);
                Notification notice=new Notification.Builder(this,EVENTS).setSmallIcon(R.drawable.delivery_status)
                    .setOnlyAlertOnce(true).setContentTitle(text).setVisibility(Notification.VISIBILITY_PUBLIC).setShowWhen(false).setAutoCancel(true)
                    .setContentIntent(PendingIntent.getActivity(this,0,open,PendingIntent.FLAG_IMMUTABLE)).build();
                manager.notify(eventID,1,notice);
                NativeBridge.enroll(dir,EMPTY,42,EMPTY);
            }
        }catch(RuntimeException unavailable){/* Retry after network or port availability changes. */}
    }
    @Override public int onStartCommand(Intent intent,int flags,int id){return START_STICKY;}
    @Override public IBinder onBind(Intent intent){return null;}
    @Override public void onDestroy(){jobs.shutdownNow();new Thread(()->NativeBridge.enroll(dir,EMPTY,38,EMPTY)).start();super.onDestroy();}
}
